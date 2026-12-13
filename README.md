# Unix incident response collector (AIX, Solaris, HP-UX, Linux)

A free, read-only POSIX shell script for triage collection on Unix systems where a forensic agent cannot run: AIX, Solaris, HP-UX, and any Linux, BSD or macOS host without one.

Built by the [TSV Group](https://tsvgroup.co) incident response team.

| | |
|---|---|
| Script | `Unix_Collection_Script.sh` |
| Version | 1.0 |
| SHA-256 | `311dbc3b1213a11af8b044a9fbfbaf22c80e2790016ae17549bd9a0f7bbc13dc` |
| Runs on | AIX, Solaris, HP-UX, Linux, BSD, macOS. Plain `/bin/sh`, no bash needed. Run as root. |

## What it collects

- System identity, uptime, patches and installed packages.
- Accounts, groups, sudoers, SSH keys and `sshd` configuration, login history.
- Processes, open network connections and listening ports, routes.
- Persistence: cron and `at`, init and rc scripts, services, kernel modules or extensions.
- A file timeline of recently changed files (default 120 days), skipping network and pseudo file systems.
- System, auth and application logs for the same look-back, plus Oracle audit (`.aud`) files if present.
- Shell histories.

Everything is packed into **one archive** plus a `.sha256` file.

## Safety

- Read-only. It changes no settings, stops nothing, installs nothing and makes no network connections.
- It writes only its archive to the output directory, and asks for `YES` first (unless `-y`).

## How to run

```sh
sha256sum Unix_Collection_Script.sh     # or: digest -a sha256 / openssl dgst -sha256
sh Unix_Collection_Script.sh             # asks for YES first
sh Unix_Collection_Script.sh -y          # no prompt, for ssh loops
```

| Option | Meaning |
|---|---|
| `-o DIR` | Output directory (default `/var/tmp`; needs a few GB free) |
| `-d DAYS` | Look-back for the file timeline and log copies (default 120) |
| `-n` | Do not copy Oracle audit files |
| `-h` | Help |

Output: `DIR/IR_<hostname>_<UTC time>.tar.gz` (or `.tar.Z` where gzip is missing) and the same name plus `.sha256`. Delete both from the host once they are safely copied off.

## Need help?

If the output shows signs of compromise, or you want a second pair of eyes on it, the [TSV Group](https://tsvgroup.co) incident response team can help: [tsvgroup.co](https://tsvgroup.co).

## License

MIT. See [LICENSE](LICENSE). Provided as is, without warranty. Test it on a non-production system first where you can, and follow your own change process.
