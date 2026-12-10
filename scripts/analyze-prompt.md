# Audit analysis prompt

Run `audit.sh` first. Then paste everything below the line into Claude Code on the server you audited. The prompt only reads the log. It changes nothing. It grades the server against [`../HARDENING.md`](../HARDENING.md).

---

You are reviewing a read-only security audit of the Debian, Ubuntu, or Raspberry Pi OS server you are running on. I ran `audit.sh` (in this `scripts/` folder) with sudo. It wrote its log into this folder, named `security-audit-<hostname>-<timestamp>.log`.

Read the newest `security-audit-*.log` in this folder. Do not run the audit yourself, and do not change anything. Produce a security assessment that maps to the controls in `../HARDENING.md`.

First, find out what this server is meant to expose, so you can judge extra ports fairly. Ask me if you cannot tell:

- Which ports should be public? A web server usually has 80 and 443, plus any service port that is published on purpose.
- How is SSH reached? Is it public on its own port, or only over a private network such as Tailscale? On a private-only server, no public address should accept SSH.
- Do other machines log in to this server by themselves (other servers, CI, backups)?
- An edge firewall (the provider's firewall, or a home router) is outside the server and does not appear in the log (HARDENING.md section 4.1). Judge what is on the server. Say that the edge must be checked separately, with a test from outside.

Grade each item PASS, ATTENTION, or FAIL. Quote one line of evidence from the log for each.

1. SSH (section 5). Root login is off. Password login and keyboard-interactive login are off, unless a second factor is set up. It listens only on the intended port and address. The effective values come from `sshd -T`, and no earlier config file overrides the hardening file (section 5.0). Modern encryption only (section 7.5).
2. Second factor (section 6). Present where SSH is public. If SSH is private and there is none, mark ATTENTION and ask whether that was a decision.
3. Host firewall (section 4.3). UFW is active and denies incoming traffic by default.
4. Open ports (sections 4.4 and 10.3). Only the expected public set. Flag every other listener on `0.0.0.0` or `[::]`, and every container published on every address. Say whether it should be kept, narrowed to `127.0.0.1`, or removed.
5. Container firewall (section 10.12). If containers publish on every address, DOCKER-USER must end in a default-deny, and must not match on `--dport`. Repeat any FINDING line from the log.
6. fail2ban (section 9.1). Active. The `sshd` jail covers the right port. The `recidive` jail reads the log file, not the journal.
7. Automatic updates (section 8.1). On. Note whether a reboot is waiting, how old the running kernel is compared with the newest installed one, and whether every package source is in the allowed list.
8. OS hardening (sections 8.2 to 8.5). AppArmor is active. The kernel settings have the expected values.
9. Accounts and sudo (sections 3.2, 8.6, 8.7). Only root has UID 0. No empty passwords. The root password is locked. No unexpected `NOPASSWD` line. Only trusted accounts are in the `sudo` and `docker` groups.
10. Keys that can log in (`authorized_keys`). Ask me to confirm each key. Flag any I do not recognize.
11. Credentials on the server (section 8.8). Flag every private key with no passphrase and say where it can log in. Flag open SSH master sockets. List the stored credential files and ask whether each token is as narrow as it can be.
12. Secrets at rest. Flag every `.env` or key file that group or others can read.
13. Docker (sections 10.1 to 10.13). No daemon port on the network. Flag privileged containers, containers on the host network, containers that mount the Docker socket, containers with no memory limit, and images that were built many months ago.
14. Forgotten services (section 7.7). Remote-desktop packages, avahi, users with lingering turned on, failed units.
15. Private network (section 4.2). If Tailscale is installed: key expiry is off, and nothing is published with Funnel.
16. Signs of a break-in (section 9.2). Are all recent logins from sources I would expect? Any unknown cron job, a service file that changed recently, a process running from a temporary folder, or an unusual SUID binary? Say plainly whether it looks clean.

Output:

1. A table with one row per item: the grade and the quoted evidence.
2. A "Fix these" list, in tiers as in `../SKILL.md` (Tier 0 first).
3. One sentence on signs of a break-in.

Quote a log line for every claim. Do not state anything the log does not show. If the log cannot answer an item, say so and say what would.
