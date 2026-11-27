# h1-program-monitor

Serverless monitor for newly listed **HackerOne public programs**. Hourly, it
fetches the public program directory (via `bbscope.com`), diffs against the
previous run, and posts any new programs to a Discord channel via webhook.

Runs entirely on GitHub-hosted runners — no workstation or home-network
dependency. A public repo gets unlimited free Actions minutes.

## Setup

1. Add a repository secret **`DISCORD_H1_MONITOR_WEBHOOK_URL`**
   (Settings → Secrets and variables → Actions) = your Discord webhook URL.
2. That's it. The workflow runs hourly (`0 * * * *`). The first run seeds a
   silent baseline (no notifications); later runs post only genuinely new
   programs.

## Manual run / validation

Actions tab → **h1-program-monitor** → **Run workflow**. Set `dry_run=true` to
validate the fetch/diff path without posting (and without needing the secret).

## Notes

- State (seen program handles) persists between runs via `actions/cache`. A
  cache miss simply re-seeds the baseline silently, so it never floods Discord.
- GitHub Actions are pinned to full-length commit SHAs (supply-chain policy).
- The monitor is stdlib-only Python (no dependencies).
