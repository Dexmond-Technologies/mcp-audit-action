# Dexmond MCP Audit Action

Zero-dependency, zero-API-key GitHub Action for deterministic **Model Context Protocol (MCP)** security auditing in CI/CD:

- **Shadow-MCP Discovery:** Recursively scans repositories for Cursor, Claude, Windsurf, and VS Code MCP configs (refusing symlinks and path traversal) and flags unapproved servers against an optional organization `allowlist.json`.
- **MCP 2025-06-18 Tool-Poisoning & Credential Audit:** Detects hidden prompt-injection tags (`<IMPORTANT>`), credential-stealing arguments (`api_key`, `secret`, `token`), destructive tool names without annotations, and hardcoded secrets in MCP config files (zero secret values echoed).
- **Cryptographic Rug-Pull Protection (`mcp-lock.json`):** Verifies MCP server commands, arguments, and tool definitions against a committed SHA-256 `mcp-lock.json` and fails with **exit code `2`** on silent schema drift.
- **Native SARIF 2.1.0 & Idempotent PR Comments:** Uploads alerts directly to GitHub Code Scanning and updates a single clean PR summary comment (`<!-- dexmond-mcp-audit-gate -->`).

## Quickstart (Zero API Key Required)

Save as `.github/workflows/mcp-security.yml`:

```yaml
name: Dexmond MCP Security Audit
on: [push, pull_request]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Dexmond MCP Audit Action
        id: mcp
        uses: Dexmond-Technologies/mcp-audit-action@v1
        with:
          scan_dir: '.'
          # allowlist: '.github/mcp-allowlist.json'
          # lockfile: 'mcp-lock.json'
          fail_on: 'high'
          sarif_output: 'dexmond-mcp-audit.sarif'
          github_token: ${{ secrets.GITHUB_TOKEN }}

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: dexmond-mcp-audit.sarif
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `scan_dir` | `.` | Workspace-relative directory to recursively scan for MCP configs |
| `allowlist` | `''` | Optional organization allowlist JSON (`{ "allowedServers": [...] }`) |
| `lockfile` | `''` | Optional `mcp-lock.json` for SHA-256 rug-pull drift detection (exit `2` on drift) |
| `tools_files` | `''` | Optional comma-separated paths to MCP `tools/list` JSON exports |
| `fail_on` | `high` | Fail threshold: `critical`, `high`, `medium`, `low`, or `none` |
| `sarif_output` | `dexmond-mcp-audit.sarif` | Output path for SARIF 2.1.0 report |
| `github_token` | `''` | Optional `GITHUB_TOKEN` for idempotent PR summary comments |

## Outputs

- `trust_score` (`0`–`100`) · `grade` (`A`–`F`) · `findings_count` · `rug_pull_detected` (`true`/`false`) · `sarif_file`

## Companion Dexmond Security Tools

- **Live Browser MCP Security Grader & Signed Trust Badge:** https://dexmond.com/free-tools/mcp-trust-badge.html
- **Full Dexmond Security Gate (DLP, 17-CWE, Supabase RLS Auto-Fix):** https://github.com/marketplace/actions/dexmond-security-gate
- **Dexmond SDK, MCP Server & CLI (`dexmond-mcp-audit`):** https://github.com/Dexmond-Technologies/dexmond-sdk

## License

MIT — Dexmond Technologies Ltd (`support@dexmond.com`)
