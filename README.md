# bb-program-monitor

Serverless monitor for newly listed **public bug-bounty programs** across
multiple platforms. Hourly, per platform, it fetches the public directory (via
`bbscope.com`), diffs against the previous run, and posts any new programs to a
**per-platform Discord channel** via webhook.

Runs entirely on GitHub-hosted runners — no workstation or home-network
dependency. A public repo gets unlimited free Actions minutes.

## Platforms

| Code | Platform | Secret |
|------|----------|--------|
| `h1`  | HackerOne  | `DISCORD_H1_MONITOR_WEBHOOK_URL`  |
| `bc`  | Bugcrowd   | `DISCORD_BC_MONITOR_WEBHOOK_URL`  |
| `it`  | Intigriti  | `DISCORD_IT_MONITOR_WEBHOOK_URL`  |
| `ywh` | YesWeHack  | `DISCORD_YWH_MONITOR_WEBHOOK_URL` |

The workflow runs all four platforms as a matrix. Each platform is independent:
its own state cache and its own Discord webhook.

## Setup

1. Add a repository secret (Settings → Secrets and variables → Actions) for each
   platform you want alerts from — e.g. `DISCORD_H1_MONITOR_WEBHOOK_URL` = your
   HackerOne-channel webhook. Add others (`BC`/`IT`/`YWH`) as you create channels.
2. That's it. The workflow runs hourly (`0 * * * *`). A platform with **no**
   secret is still tracked but not posted (and never fails the run), so you can
   enable platforms incrementally.

The first run per platform seeds a silent baseline (no notifications); later
runs post only genuinely new programs.

## Manual run / validation

Actions tab → **program-monitor** → **Run workflow**. Set `dry_run=true` to
validate fetch/diff for all platforms without posting (and without any secret).

## Notes

- Per-platform state (seen program handles) persists via `actions/cache`. A
  cache miss re-seeds that platform's baseline silently, so it never floods.
- Coverage/latency = bbscope's: it lists programs it has scraped structured
  scope for, so brand-new programs appear once bbscope ingests them.
- GitHub Actions are pinned to full-length commit SHAs (supply-chain policy).
- `program-monitor.py` is stdlib-only Python (no dependencies). Select a
  platform with `--platform {h1,bc,it,ywh}`.
