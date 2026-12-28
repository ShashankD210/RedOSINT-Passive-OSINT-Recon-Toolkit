# Backup and Recovery

RedOSINT writes reconnaissance reports locally. Those reports may contain
sensitive target information, discovered hostnames and IP addresses, WHOIS
records, historical URLs, and analyst notes. Treat report directories as
sensitive operational data.

## What to back up

Back up only the report output directories and any explicitly approved
operator-owned configuration needed to reproduce the workflow.

- CLI default: `./osint_recon_out/` relative to the working directory.
- Dashboard default: `~/.local/share/redosint/reports/` on Linux and macOS.
- If `--output DIR` was used, back up that selected directory instead.

Do not put provider API keys, tokens, passwords, or private keys in the report
backup. Keep credentials in an approved secret manager and recover them through
that manager. Do not commit reports or backup archives to this repository.

## Backup procedure

1. Stop active scans and close the local dashboard before taking a filesystem
   snapshot, so a report is not copied while it is being written.
2. Use an approved backup tool that encrypts data before it leaves the device.
   Restrict access to the backup and its decryption key independently.
3. Back up the complete report directory, including JSON, Markdown, HTML, and
   any flat exports that are required for your engagement.
4. Retain at least one encrypted copy separate from the workstation. Follow
   the engagement's retention and deletion requirements; do not retain target
   data longer than authorized.
5. Record the backup date, source directory, backup identifier, and the
   operator responsible in the engagement's approved record system. Do not
   record secrets in that inventory.

A practical schedule is after each completed engagement or meaningful scan,
with a periodic encrypted workstation backup between engagements. Choose
frequency and retention based on the data's sensitivity and engagement rules.
The built-in 30-day report cleanup is not a backup mechanism.

## Recovery procedure

1. Confirm that the engagement still authorizes access to the backed-up data
   and that the restore destination is access-restricted.
2. Restore from the encrypted backup into a new, empty directory. Do not
   overwrite a current report directory during initial validation.
3. Check that expected files are present and that JSON reports parse, for
   example:

   ```bash
   python -c "import json, pathlib; files=list(pathlib.Path('restore-check').glob('*_recon.json')); [json.loads(p.read_text(encoding='utf-8')) for p in files]; print(f'Validated {len(files)} JSON report(s)')"
   ```

4. Compare restored files with the backup manifest or checksums produced by
   your backup system. Investigate missing or altered files before relying on
   the restored data.
5. Move validated data to its approved working location and reapply
   least-privilege filesystem permissions. On POSIX systems, RedOSINT-created
   report files use mode `0600` and newly created output directories use
   mode `0700`.
6. Re-provision API credentials separately from the secret manager only if
   the engagement still requires them. Never restore credentials from an
   unencrypted report archive.

## Incident and deletion handling

If a device or backup is lost, follow the organization's incident-response
process and the engagement's notification requirements. If a target requests
deletion or the engagement expires, remove working copies and backups according
to the applicable retention policy, including snapshots and replicated copies.
Record completion without copying sensitive report contents into the audit
record.
