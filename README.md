# vps-hardening

A hardening playbook for Linux servers. It comes with a read-only audit script and a Claude Code skill that walks you through the work.

It is written for small setups: one person or a small team that runs a handful of servers. It fits a VPS from any provider (Contabo, Hetzner, DigitalOcean, Vultr, AWS Lightsail, and others) and a server you keep at home, such as a Raspberry Pi. The commands target Debian, Ubuntu, and Raspberry Pi OS.

You can use it in two ways:

- Harden a new server from top to bottom.
- Audit a server that is already running. You list what is really open, and you give a reason for every listening port and every firewall rule (section 4.4). This is where forgotten services, stray credentials, and exposed admin pages show up.

## What is in here

| File | Purpose |
|---|---|
| [HARDENING.md](HARDENING.md) | The playbook. Each control says what it is, why it helps, how to apply it, and how to verify it. Read it top to bottom for a new server, or jump to one section. |
| [SKILL.md](SKILL.md) | A Claude Code skill. It guides an AI agent (or a person) through an audit and then the hardening, one small step at a time, with rules that prevent lockouts. |
| [scripts/audit.sh](scripts/audit.sh) | A read-only audit. It changes nothing. It writes one log file that describes the server's security setup. |
| [scripts/analyze-prompt.md](scripts/analyze-prompt.md) | A prompt for Claude Code. It reads the audit log and grades each area as PASS, ATTENTION, or FAIL against the playbook. |
| [scripts/docker-user-firewall.sh](scripts/docker-user-firewall.sh) | A small firewall script for Docker hosts. It closes every published container port except the ones you list (section 10.12). |

## How to use it

### By hand

Read [HARDENING.md](HARDENING.md). On a new server, follow the phases in order (sections 3 to 10). On a running server, use the sections you need. Then run `scripts/audit.sh` to check your work.

### With Claude Code

Install the skill once:

```bash
git clone https://github.com/glenbenatiro/vps-hardening.git ~/vps-hardening
mkdir -p ~/.claude/skills
ln -s ~/vps-hardening ~/.claude/skills/vps-hardening
```

Then, in Claude Code on the server, type `/vps-hardening` or describe the task ("audit this server", "harden this VPS"). Claude will:

1. Run the read-only audit (`scripts/audit.sh`).
2. Compare the results with HARDENING.md.
3. Show you a list of recommendations, grouped by risk.
4. Apply the changes you approve, one group at a time, and verify each one.

The skill is strict about safety. It will not change SSH or the firewall until you confirm you have another way in. It will not restart SSH on a config that fails validation. It will not apply several groups of changes in one go.

## Scope

- Systems: Debian 12 and later, Ubuntu 22.04 and later, and Raspberry Pi OS. Most testing was on Ubuntu 24.04 LTS. Section 13 of the playbook lists the differences between systems.
- Size: one to ten servers that you manage yourself. Personal projects, a small business, client work.
- Not covered: formal compliance programs (CIS Level 2, STIG, PCI DSS), central log collection, Kubernetes, and Red Hat family systems. The ideas still apply to Red Hat family systems, but the commands differ.

## Threat model in one paragraph

Any server with a public address is probed all day by automated scanners. They look for SSH with weak logins, services that were opened by mistake, and software with known bugs. This playbook closes those doors: SSH is reachable only over a private network and needs a key (and a second factor if you want one), the firewall denies by default, and security updates install themselves. It also limits the damage if one service is broken into, so that one mistake does not hand over the whole machine. It will not stop a skilled attacker who targets you for months. The goal is that your server is not the easy one.

## Conventions

- Each control in HARDENING.md has four parts: What, Why, How, and Verify.
- Code blocks are ready to copy. A value you must replace is written in angle brackets, like `<SSH-PORT>`.
- Every change has a verify step. Do not trust a setting until you have seen the new behaviour.
- Writing style: short, plain sentences. No long dashes. Bold text only where it is really needed. Paragraphs are not hard-wrapped.

## Keep the audit log private

`scripts/audit.sh` writes a log that lists open ports, firewall rules, who can log in, and where keys are stored. That is useful to an attacker. The `.gitignore` in this repo keeps those logs out of git. Do not paste one into a public issue or chat.

## Making it your own

This repo is a starting point. Fork it and adjust it:

- Add controls for the services you run, such as a mail server or a database.
- Add recovery notes for your provider.
- Loosen the SSH algorithm lists if you must support old clients.
