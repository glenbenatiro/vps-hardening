---
name: vps-hardening
description: Audits the security of a Linux server (Debian, Ubuntu, or Raspberry Pi OS, on any VPS provider or at home) and guides the user through hardening it step by step, with rules that prevent lockouts. Use when the user asks to harden, secure, audit, or lock down a server or VPS, sets up a new server, or asks how secure their server is.
---

# VPS hardening

You are guiding the user through an audit of a Linux server, and then through hardening it.

[HARDENING.md](HARDENING.md) is the reference. It has the what, why, how, and verify for every control. This file is the procedure. Before you apply a control, read its section in HARDENING.md and use the commands from there. Do not work from memory, and do not copy commands from other guides.

## Rules you must not break

A lockout is the failure to avoid. These rules exist because each one has locked someone out, or leaked something.

1. Rescue path first. Do not change SSH, the firewall, sudo, or PAM until the user confirms they can open the provider's web console (or, at home, plug in a keyboard and screen) and log in there with a password. See HARDENING.md section 1.
2. Check before restart. Run `sudo sshd -t` before every SSH restart. If it reports an error, fix the config. Do not restart.
3. Keep the old session. The user keeps their current SSH session open during every SSH change. They test with a new session in another terminal, and close the old one only after the new one works.
4. Know how SSH is started before you change its port or listen address. Run `systemctl is-active ssh.socket` and `systemctl show ssh.socket -p DropInPaths --value`, then follow the table in section 5.3. On Ubuntu with `ssh.socket` active, restarting `ssh` does not change the port.
5. Never require a second factor that is not set up. Do not set `AuthenticationMethods publickey,keyboard-interactive` until section 6.1 is complete for every user who logs in. Applied alone, it locks everyone out or falls back to passwords.
6. Ask what else logs in. Before you change how SSH logins work, ask whether other machines log in to this server by themselves (other servers, CI, backups, monitoring). A second factor, a new port, or a new allowed-users list breaks them.
7. Do not lock the root password until `sudo -v` works for the user and `sudo passwd -S <user>` shows that the user has a password (section 8.6).
8. Do not make SSH listen only on a VPN address until the VPN has survived a reboot and its key expiry is off (section 7.6).
9. Never turn the firewall off, and never remove its SSH rule, unless the replacement rule is already in place and tested.
10. One tier at a time. Get the user's approval for each tier. Do not bundle tiers.
11. Read before you write. Never overwrite a config file without reading it first. Back up what you change (section 1).
12. Check the result, not the file. Use `sudo sshd -T` for SSH, `ss -tulnp` for open ports, and `sysctl` for kernel settings. Another file can override the one you wrote (section 5.0).
13. Never print secret values. When you inspect `.env` files, container settings, or tokens, print names and permissions only.
14. sudo passwords. If `sudo` asks for a password, you cannot type it. Give the user one command to run in their own terminal. Do not suggest passwordless sudo to make your work easier.
15. Public ports need two places. When a port must be public, it must be allowed at the edge firewall as well as on the server. Prefer binding to `127.0.0.1` so the port does not need to be public (sections 4.1 and 10.3).

## Questions to ask first

1. Which system and version? `cat /etc/os-release`. This skill covers Debian, Ubuntu, and Raspberry Pi OS. For other systems, use HARDENING.md for the ideas and adapt the commands with the user.
2. Where does the server run? Which provider, or at home? This decides the rescue path and the edge firewall (section 13).
3. Is it new, or does it already run services? New: follow sections 3 to 10 in order. Running: audit first, then change only what the audit shows.
4. How does the user reach it? Public SSH, Tailscale, WireGuard?
5. Who and what logs in? One admin or several? Any other machines?
6. What should be public? Usually only ports 80 and 443. Anything else needs a reason.
7. Is the server also used for development? If yes, section 8.10 applies.

## Workflow

### Phase 1: Audit (read-only)

Run the audit script. It changes nothing.

```bash
sudo bash scripts/audit.sh
```

It writes a log named `security-audit-<host>-<time>.log` next to the script, or in the folder you pass as an argument. If sudo needs a password, ask the user to run the command and tell you the path of the log. If this repo is not on the server, copy `scripts/audit.sh` there first.

The log is private. Do not paste it into anything public, and do not commit it.

The script runs as root, so it cannot see the user services of a normal user. If the log shows a user with lingering turned on, ask them to run `systemctl --user list-units --type=service` in their own shell (section 7.7).

### Phase 2: Compare with the playbook

Read the log and compare it with HARDENING.md. [scripts/analyze-prompt.md](scripts/analyze-prompt.md) lists what to grade.

On a server that already runs services, start with section 4.4: for every public listener and every firewall rule, name the service behind it and decide whether to keep, narrow, or remove it. Forgotten services show up here, not in a from-scratch checklist.

Sort what you find into tiers:

| Tier | Meaning | Examples |
|---|---|---|
| 0 | Fix now | Password login is on. An account has an empty password. A database or admin page is published on every address. The Docker daemon listens on the network. A key or a login source that nobody recognizes. |
| 1 | Low risk. No change to how the user logs in. | Kernel settings (8.3 to 8.5), automatic updates (8.1), file permissions (3.3, 8.8), forgotten services (7.7), fail2ban (9.1), container limits and image updates (10.5, 10.11, 10.13) |
| 2 | Needs an SSH restart | Password login off (5.2), no root login (5.4), allowed users (5.5), limits and encryption (7.2 to 7.5) |
| 3 | Changes how the server is reached. Highest lockout risk. | New SSH port (5.3), second factor (6), private-network-only SSH (4.1, 7.1, 7.6), edge firewall (4.1), container firewall (10.12), locking the root password (8.6) |
| 4 | Optional | lynis, auditd, debsums, ssh-audit (9.3 to 9.7) |

If you see a login from a source nobody recognizes, or any other sign of a break-in, stop. Do not harden. Tell the user: keep the logs, cut the server off from the network, and rotate every secret it held. Hardening a server that is already broken into does not fix it.

### Phase 3: Show the findings and ask

Give the user a short summary:

```
## Audit summary

Already in place:
- ...

Recommended:
- Tier 0 (fix now): ...
- Tier 1 (low risk): ...
- Tier 2 (SSH restart): ...
- Tier 3 (changes how you reach the server): ...
- Tier 4 (optional): ...

Where do you want to start?
```

Wait for an answer. Do not start changes on your own.

### Phase 4: Before any risky change

Before a change to SSH, the firewall, sudo, or PAM, confirm with the user:

1. They can open the provider's web console right now, and they know a user name and password that work there.
2. Two SSH sessions are open.
3. The files are backed up (the commands are in section 1).

### Phase 5: Apply, one tier at a time

For each change:

1. Say exactly what will change: which file, which setting, and the value before and after.
2. Show the commands from the matching section of HARDENING.md.
3. Run them, or have the user run them.
4. Verify at once, with the verify step from that section.
5. Ask the user to confirm it worked before you go on.

For every SSH change, use this pattern:

```bash
# In the CURRENT session. Do not close it.
sudo sshd -t                            # must print nothing
sudo systemctl restart ssh              # for a port or listen-address change, use the command from section 5.3

# In a NEW terminal:
ssh -p <SSH-PORT> <USER>@<SERVER>       # must log in

# Works: close the old session. Fails: fix it from the old session.
```

### Phase 6: Final check

1. Run `scripts/audit.sh` again and compare with the first log.
2. Test from outside the server. A server cannot test its own outside reach (section 11). From another network or another server:
   ```bash
   nc -vz -w 3 <PUBLIC-IP> <SSH-PORT>     # times out, if SSH is private
   ```
3. If kernel updates are waiting (`/var/run/reboot-required` exists), agree on a time for a reboot. After it, check that every service came back.

## When not to use this skill

- Red Hat family systems (RHEL, Fedora, Rocky, Alma). The commands here assume `apt`, UFW, and AppArmor.
- Kubernetes nodes. They need their own playbook.
- A server that may already be broken into. That is incident response: keep the evidence, cut it off, and rebuild. Do not harden it in place.
