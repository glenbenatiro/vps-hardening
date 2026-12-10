# VPS Hardening Playbook

A step-by-step playbook for hardening a Linux server that one person or a small team looks after. Each control has four parts: What it is, Why it helps, How to apply it, and how to Verify it. You can read it as a reference or follow it as a runbook.

Works on: Debian 12 and later, Ubuntu 22.04 and later, and Raspberry Pi OS. Most testing was on Ubuntu 24.04 LTS. It fits a VPS from any provider and a server you keep at home. Section 13 lists what differs between systems and providers.

Not covered: formal compliance programs (CIS Level 2, STIG, PCI DSS), central log collection, Kubernetes, rootless containers, and Red Hat family systems. Those matter at a larger scale. This playbook is sized for a few servers that you manage yourself.

## Contents

0. [Scope and threat model](#0-scope-and-threat-model)
1. [Before you start](#1-before-you-start)
2. [The layers](#2-the-layers)
3. [Phase 1: Foundation](#3-phase-1-foundation)
4. [Phase 2: Network perimeter](#4-phase-2-network-perimeter)
5. [Phase 3: SSH hardening](#5-phase-3-ssh-hardening)
6. [Phase 4: A second factor for SSH](#6-phase-4-a-second-factor-for-ssh)
7. [Phase 5: Lock down access](#7-phase-5-lock-down-access)
8. [Phase 6: OS and kernel hardening](#8-phase-6-os-and-kernel-hardening)
9. [Phase 7: Detection and monitoring](#9-phase-7-detection-and-monitoring)
10. [Phase 8: Docker](#10-phase-8-docker)
11. [Verification checklist](#11-verification-checklist)
12. [Recovery: if you lock yourself out](#12-recovery-if-you-lock-yourself-out)
13. [Differences between systems and providers](#13-differences-between-systems-and-providers)
14. [References](#14-references)

## 0. Scope and threat model

### Who this is for

You run one to ten servers for personal projects, a small business, or client work. You log in over SSH from a known set of devices. Ideally you reach the servers over a private network such as Tailscale or WireGuard.

### What we defend against

| Threat | How likely | What this playbook does about it |
|---|---|---|
| Automated SSH login attempts from random addresses | Very high. It never stops on a public address. | SSH is not reachable from the public internet. It needs a key, so guessing passwords cannot work. |
| A bug in a public service (a web app, n8n, WordPress) being exploited | High | Only the reverse proxy is public. Updates install themselves. Containers are confined. Admin pages are not public. |
| A stolen SSH key | Medium | A passphrase on the key, a second factor, and a private network. |
| A bad or hijacked software package (a supply-chain attack) | Medium | Narrow tokens, no build tools on production where possible, install scripts turned off, and pinned versions. |
| Misuse by someone who has access | Low | sudo logging and one key per person and device. |
| Physical access, or a breach at the provider | Low | Out of scope. |

### What "good enough" looks like

Five layers, so that one failure does not expose the whole server:

1. Network reach: an edge firewall and a private network.
2. Host firewall: UFW, plus the DOCKER-USER rules for containers.
3. SSH: keys, an optional second factor, a non-default port, and a list of allowed users.
4. The operating system: automatic updates, AppArmor, and kernel settings.
5. Applications: containers with limits, no exposed Docker socket, and narrow credentials.

An attacker then has to get through several separate layers.

## 1. Before you start

Before you change SSH or the firewall, make sure you have another way in. A locked-out server can be rescued, but only if the rescue path already works.

### Your rescue path

| Where the server runs | Rescue path |
|---|---|
| A VPS | The provider's web console (it works like a screen and keyboard plugged into the server), or the provider's rescue system. Section 13 lists the name for each provider. |
| At home (for example a Raspberry Pi) | A keyboard and screen. Or shut it down, put the disk or SD card into another computer, and fix the files there. |

Checklist:

- [ ] You can log in to the provider's control panel, and that account has a strong password and two-factor authentication.
- [ ] You have opened the web console once and seen a login prompt.
- [ ] You know a user name and password that work on the console. The console does not accept SSH keys. Your sudo user needs a strong password for this (section 3.1).
- [ ] You keep at least two SSH sessions open while you change the SSH config: one to make the change, and one as a safety net.
- [ ] You run `sudo sshd -t` before every SSH restart. It checks the config for errors.
- [ ] For a change that could cut you off, you schedule an automatic undo before you apply it, and cancel it only after a login from a new terminal works. If nothing logs in, the old settings come back by themselves. The undo uses the same apply command as the change (section 5.3). If the file is new, the undo removes it instead of copying it back. A timer like this does not survive a reboot.
  ```bash
  sudo cp -a /etc/ssh/sshd_config.d/00-hardening.conf /root/00-hardening.conf.before
  sudo systemd-run --unit=ssh-undo --on-active=15min /bin/sh -c \
    'cp -a /root/00-hardening.conf.before /etc/ssh/sshd_config.d/00-hardening.conf && sshd -t && systemctl restart ssh'
  systemctl list-timers ssh-undo.timer    # shows when it fires
  # Make the change and apply it. Then, after a login from a NEW terminal works:
  sudo systemctl stop ssh-undo.timer
  ```
- [ ] You have a backup of the files you are about to change:
  ```bash
  sudo cp -a /etc/ssh /root/etc-ssh.bak.$(date +%F)
  sudo cp -a /etc/sudoers /etc/sudoers.d /root/sudoers.bak.$(date +%F)
  sudo cp -a /etc/pam.d/sshd /root/sshd-pam.bak.$(date +%F)
  ```

### Things that have locked people out

1. Restarting SSH with a `Match` block that is valid but excludes you.
2. Resetting UFW on a remote server without allowing SSH again.
3. Setting `AllowUsers someuser` when that user does not exist or has no key.
4. Requiring a second factor before it is set up. If the SSH config asks for `keyboard-interactive` but no code generator is configured, nobody can log in (section 6).
5. Binding SSH to a VPN address on a server where the VPN may not come up (section 7.6).
6. VPN key expiry. Tailscale device keys expire after 180 days by default. When the key expires, the server drops off the private network. If SSH is only reachable over that network, you are locked out, months after the change that caused it. Turn key expiry off for servers (section 4.2).
7. Changing the SSH port or listen address on Ubuntu and then only reloading SSH. On Ubuntu the listening socket belongs to systemd, so the old port stays open and the new one never opens (section 5.3).
8. Locking the root password before checking that sudo works for your own user, or when your own user has no password for the console.

The phases below are ordered to avoid all of these.

## 2. The layers

```mermaid
flowchart TD
    NET([Public internet]) --> EDGE["Edge firewall<br/>provider firewall or home router"]
    VPN([Private network<br/>Tailscale or WireGuard]) --> UFW
    EDGE --> UFW["Host firewall, UFW<br/>guards services on the host"]
    EDGE --> DU["DOCKER-USER rules<br/>guard published container ports"]
    UFW --> SSH["SSH<br/>key, optional second factor"]
    DU --> PROXY["Reverse proxy<br/>ports 80 and 443"]
    PROXY --> APPS["Apps in containers"]
    subgraph HOST["On the host: automatic updates, AppArmor, kernel settings"]
        SSH
        PROXY
        APPS
    end
```

Two things in this picture surprise people:

- UFW does not filter ports that Docker publishes. Container traffic takes a different path through the firewall. Section 10.12 explains this and closes the gap.
- The edge firewall sits outside the server, so nothing on the server can bypass it. It is the safety net for mistakes made on the host.

The principle: no single mistake should expose the whole server.

## 3. Phase 1: Foundation

Do this first. You are logged in as root, through the provider's console or the first SSH login.

### 3.1 Create a sudo user

What: A normal user account that becomes root through `sudo` when needed.

Why: Every Linux server has a user called root, so attackers always try it. A named user is one more thing they must guess. sudo also records who ran what.

How (as root):

```bash
adduser <YOUR-USERNAME>          # asks for a password. Use a strong one and store it in a password manager.
usermod -aG sudo <YOUR-USERNAME>
mkdir -p /home/<YOUR-USERNAME>/.ssh
cp ~/.ssh/authorized_keys /home/<YOUR-USERNAME>/.ssh/
chown -R <YOUR-USERNAME>:<YOUR-USERNAME> /home/<YOUR-USERNAME>/.ssh
chmod 700 /home/<YOUR-USERNAME>/.ssh
chmod 600 /home/<YOUR-USERNAME>/.ssh/authorized_keys
```

The password is not used for SSH. It is used for `sudo` and for the provider's web console, which is your rescue path.

On Raspberry Pi OS the first user already exists and may use sudo without a password. Section 8.7 changes that.

Verify:

```bash
# From a second terminal, before you close the root session:
ssh <YOUR-USERNAME>@<SERVER>
sudo -v     # asks for your password, then returns with no error
```

Do not close the root session until the new user can log in and use sudo.

### 3.2 No empty passwords

What: Make sure no account has an empty password.

Why: An empty password is a free login anywhere passwords are accepted.

Verify:

```bash
sudo awk -F: '$2==""{print "EMPTY: "$1}' /etc/shadow
# No output is the good result.
```

If an account is listed, set a password for it or lock it: `sudo passwd -l <username>`.

### 3.3 Permissions on ~/.ssh

What: Only you may read your SSH keys and config.

Why: OpenSSH refuses keys and configs that other users can read. Loose permissions also let another user on the server copy your keys.

How:

```bash
chmod 700 ~/.ssh
chmod 600 ~/.ssh/authorized_keys ~/.ssh/id_* ~/.ssh/config 2>/dev/null
chmod 644 ~/.ssh/*.pub ~/.ssh/known_hosts 2>/dev/null
```

Verify:

```bash
ls -la ~/.ssh
# The folder shows drwx------ and private keys, config, and authorized_keys show -rw-------
```

## 4. Phase 2: Network perimeter

Set up the outer layers before you harden SSH. The SSH changes then happen behind a firewall.

### 4.1 Edge firewall (provider firewall or home router)

What: A firewall that filters traffic before it reaches your server. On a VPS it is a feature in the provider's control panel. At home it is your router.

Why: It works even when the host firewall is off, wrong, or not started yet. It also sits outside the server, so Docker cannot bypass it. A container published on every address writes its own firewall rules and slips past UFW (section 10.3). Those rules live on the server. The edge firewall filters before the traffic gets there. A default-deny edge firewall is the one layer that reliably catches a port opened by mistake.

How: Find the firewall feature of your provider. Section 13 has a table. Then allow only what you need. A typical small server:

| Action | Protocol | Port | Source | Why |
|---|---|---|---|---|
| Allow | TCP | 80 | Any, IPv4 and IPv6 | Redirect to HTTPS, and certificate renewal over HTTP |
| Allow | TCP | 443 | Any, IPv4 and IPv6 | HTTPS, the front door of the reverse proxy |
| Allow | TCP | `<SSH-PORT>` | Your own address, or nothing | SSH. Leave this rule out to make SSH reachable over the private network only. |
| Allow | UDP | 41641 | Any, IPv4 and IPv6 | Optional. Lets Tailscale make direct connections. Without it Tailscale still works through its relay servers, only slower. |
| Allow | ICMP | | Any, IPv4 and IPv6 | Ping, and messages IPv6 needs to size packets |
| Drop | Any | Any | Any | Everything else. Put it last. |

Notes:

- Write rules for both IPv4 and IPv6. If the server has a public IPv6 address, an IPv4-only rule leaves the IPv6 side open or closed by accident.
- Leave outgoing traffic open unless you know every address the server calls. The server needs it for updates, certificates, and the private network.
- To make SSH private, do not add the SSH rule at all. SSH then arrives only through the VPN tunnel. This is the simplest way to take SSH off the internet. It needs no change on the server, so it cannot break at boot.
- This is also the safety net for Docker. A container port you did not allow here cannot be reached from the internet, even if it is published on every address.
- Some provider firewalls do nothing until they hold at least one rule or are attached to the server. After you set it up, test from outside (section 11).
- If your sites sit behind a CDN such as Cloudflare, change the source of the 80 and 443 rules to the CDN's address ranges (section 10.8).

At home: your router is the edge firewall. Do not forward ports to the server unless a service must be public. Never forward the SSH port. Use the private network in section 4.2. Check that the router's IPv6 firewall blocks incoming connections. Many home connections give every device a public IPv6 address.

Verify: From a network that is not your own, try to connect to a port you did not allow. It should time out. Do not test from the server itself. A server cannot test its own outside reach (section 11).

### 4.2 Private network (Tailscale)

What: A private, encrypted network between your devices. Each device gets a private address (for Tailscale, one that starts with `100.`), wherever it is. WireGuard and ZeroTier do the same job. This playbook uses Tailscale in its examples.

Why:

- SSH and admin pages can be reachable only over the private network. A stranger cannot even open a connection to them.
- You reach the server the same way from home, the office, and your phone.
- Each device has its own identity. You can remove one device without touching the others.

How:

```bash
# On the server
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
# Open the link it prints, and sign in.

sudo systemctl enable tailscaled        # start at boot
sudo tailscale set --auto-update        # keep Tailscale itself patched
```

Then do these three things in the Tailscale admin console. They matter as much as the install.

1. Turn off key expiry for servers. Device keys expire after 180 days by default. A laptop just asks you to sign in again. A server that you reach only over Tailscale drops off the network and locks you out. In the console: Machines, the server's menu, Disable key expiry. The cleaner way is to give servers a tag (for example `tag:server`). A tagged device has key expiry off by default and is not tied to one person's account.
2. Write access rules. A new Tailscale network lets every device reach every port on every other device. One infected laptop or phone can then reach every server. Replace the default policy with rules that say which devices may reach which servers and ports.
3. Protect the account. The Tailscale account is now the key to all your servers. Use a strong sign-in with two-factor authentication, and remove devices you no longer use.

Verify:

```bash
tailscale status
tailscale ip -4                          # the server's private address
systemctl is-enabled tailscaled          # enabled
tailscale status --peers=false --json | grep -i '"KeyExpiry"' || echo "key expiry is off"
tailscale funnel status                  # "No serve config" is the good result
```

From another device on the private network, ping the server by its Tailscale name.

Notes:

- `tailscale funnel` publishes a local service to the whole internet. `tailscale serve` shares it inside your private network only. Check both after any experiment: `tailscale serve status` and `tailscale funnel status`.
- Tailscale depends on its coordination service. If Tailscale stops working on the server and SSH is reachable only through it, you need the provider's console. Check that the console works before you need it.

### 4.3 Host firewall (UFW)

What: UFW is a simple front end for the Linux firewall. It denies incoming traffic by default and allows outgoing traffic.

Why: It stops a service on the host that listens on a public address by mistake, such as a forgotten development server. It does not cover ports that Docker publishes. Those need section 10.3 and section 10.12.

How:

```bash
sudo apt install ufw
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw default deny routed       # do not forward traffic for other machines

# Only if a web server runs directly on the host. A reverse proxy in Docker does not use these rules.
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp

# SSH on port 22 for now. Section 5.3 moves it, and section 7.1 narrows it.
sudo ufw allow 22/tcp

sudo ufw logging medium
sudo ufw enable
```

Verify:

```bash
sudo ufw status verbose
# Status: active
# Default: deny (incoming), allow (outgoing), deny (routed)
```

### 4.4 Auditing a server that is already running: explain every open port

What: On a new server you build the firewall from nothing. On a server that has run for a while, firewall rules and services have piled up: old experiments, software that opened a port when it was installed, a remote-desktop tool you forgot. Before you trust the perimeter, list what is really open and give a reason for each item.

Why: Most real exposure is not a missing control. It is a forgotten one. A firewall rule someone added months ago, or a service that listens on every address since install, is an open door nobody remembers.

How:

```bash
# 1. Every listener on a public address, TCP and UDP, IPv4 and IPv6, with its process
sudo ss -tulnp | grep -E '0\.0\.0\.0:|\[::\]:'

# 2. For a port you cannot name, find the process
sudo lsof -i :<PORT>
ps -p <PID> -o pid,ppid,user,cmd

# 3. Every UFW rule. For each one ask: why is this here?
sudo ufw status numbered
```

For each open port, decide:

- Keep. It is a public service you intend to run, such as 443.
- Narrow. Bind it to `127.0.0.1` or the private network, or limit the rule to your own address.
- Remove. Stop the service and delete the firewall rule that went with it.

A firewall rule with no service behind it is a hole waiting for the next program that takes that port.

Verify:

```bash
sudo ss -tulnp | grep -E '0\.0\.0\.0:|\[::\]:'   # only ports you can name
sudo ufw status numbered                          # every rule matches a service you run on purpose
```

Example: on one server, `ufw status` showed ports 4000 (TCP and UDP) and 5353 (UDP) open. Tracing them led to a remote-desktop service and a network-discovery service (avahi). A server with no screen needs neither. Both were removed, with their rules. A from-scratch checklist would not have found them. Explaining every open port did.

## 5. Phase 3: SSH hardening

Keep at least two sessions open, and run `sudo sshd -t` before every restart.

### 5.0 Where SSH settings go

Put your settings in one file of your own: `/etc/ssh/sshd_config.d/00-hardening.conf`.

The name matters. For each setting, SSH keeps the first value it reads. The files in `sshd_config.d` are read in name order, before the rest of `sshd_config`. A file that starts with `00-` is read first, so nothing else can override it. Cloud images often ship a file named `50-cloud-init.conf` that turns password login on. It beats a file named `99-something.conf`, and password login stays on without any warning.

Two rules follow from this:

- Never trust the file you wrote. Always check the value SSH really uses: `sudo sshd -T | grep -i <setting>`.
- To apply a change: `sudo sshd -t && sudo systemctl restart ssh`. Changes to the port or listen address need one more step on Ubuntu (section 5.3).

### 5.1 SSH keys

What: Log in with a key pair, not a password.

Why: A key cannot be guessed. The private half never leaves your device. The server only sees a signature.

How (on your own computer, not the server):

```bash
ssh-keygen -t ed25519 -C "<DEVICE-NAME>"
# Set a strong passphrase. It protects the key if the computer is stolen.
ssh-copy-id -p 22 <YOUR-USERNAME>@<SERVER>
```

Use one key per device, and name each key after its device. When a device is lost you remove that one line from `authorized_keys`.

If a device always connects from the same address, for example its address on your private network, tie the key to that address. Put `from="<ADDRESS>"` in front of the key in `~/.ssh/authorized_keys` on the server:

```
from="100.64.0.10" ssh-ed25519 AAAA... laptop
```

A copy of that key is then useless from anywhere else. Test a new login before you close your session.

Verify:

```bash
ssh -p 22 <YOUR-USERNAME>@<SERVER>    # logs in without asking for the account password
```

### 5.2 Turn off password login

What: SSH refuses passwords completely.

Why: Password guessing can no longer work, even against a weak password.

How: Add to `/etc/ssh/sshd_config.d/00-hardening.conf`:

```
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
```

`KbdInteractiveAuthentication` is a second way to ask for a password. Section 6 turns it back on if you add a second factor.

```bash
sudo sshd -t && sudo systemctl restart ssh
```

Verify:

```bash
sudo sshd -T | grep -iE 'passwordauth|kbdinteractive'    # both say no
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 22 <YOUR-USERNAME>@<SERVER>
# Must fail with "Permission denied".
```

The cloud-init trap. On a VPS image, a tool called cloud-init sets up the server on first boot. It can write `PasswordAuthentication yes` into `/etc/ssh/sshd_config.d/50-cloud-init.conf`, and it can do so again if it ever reruns. Your `00-hardening.conf` already wins, because it is read first. Close the source as well, in one of two ways:

```bash
# Option A: tell cloud-init to keep passwords off. The file name must sort LAST, because
# cloud-init lets later files override earlier ones, and providers ship files like 99-ssh.cfg.
echo 'ssh_pwauth: false' | sudo tee /etc/cloud/cloud.cfg.d/zz-disable-ssh-pwauth.cfg
sudo sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config.d/50-cloud-init.conf

# Option B: turn cloud-init off once the server is set up. Do this only if your provider
# does not use cloud-init on later boots (for example to set up the network after a resize).
sudo touch /etc/cloud/cloud-init.disabled
```

Check which value cloud-init would apply:

```bash
grep -rs ssh_pwauth /etc/cloud/cloud.cfg /etc/cloud/cloud.cfg.d/    # the last file in name order wins
```

### 5.3 Move SSH to another port

What: SSH listens on a port other than 22.

Why: This is not real protection. A scan finds the new port. But it removes almost all automated login noise, so the logs stay readable. If SSH is reachable only over the private network, this step is optional.

Pick a port between 1024 and 65535 that no common service uses.

First find out how SSH is started on your system. It decides which commands apply the change.

```bash
systemctl is-active ssh.socket                       # active means systemd owns the listening port
systemctl show ssh.socket -p DropInPaths --value     # where the socket gets its port from
```

| What you see | Meaning | How to apply a port change |
|---|---|---|
| `ssh.socket` is inactive | SSH opens its own port. Normal on Debian, Raspberry Pi OS, and Ubuntu 22.04. | `sudo systemctl restart ssh` |
| `ssh.socket` is active, and `DropInPaths` is empty or under `/run/systemd/generator/` | systemd opens the port and reads it from the SSH config. Normal on Ubuntu 24.04 and 26.04. | `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket` |
| `DropInPaths` shows a file under `/etc/systemd/system/ssh.socket.d/` | Someone set the port by hand in that file. The `Port` setting in the SSH config is ignored. | Edit that file, then `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`. Or delete the file to go back to the row above. |

In the two socket cases, `sudo systemctl reload ssh` or `restart ssh` does not change the port. There is no error. The old port just stays open. Always check with `ss` afterwards.

How:

```bash
# 1. Allow the new port in UFW first. If SSH is public, allow it at the edge firewall too.
sudo ufw allow <SSH-PORT>/tcp

# 2. Listen on BOTH ports for now. If you write only the new port, port 22 closes at once.
printf 'Port 22\nPort <SSH-PORT>\n' | sudo tee /etc/ssh/sshd_config.d/01-port.conf

# 3. Check the config, then apply it with the command from the table above.
sudo sshd -t
sudo systemctl daemon-reload && sudo systemctl restart ssh.socket    # Ubuntu 24.04 and later
# sudo systemctl restart ssh                                         # Debian, Raspberry Pi OS

# 4. Check that both ports listen.
sudo ss -tlnp | grep -E ':22 |:<SSH-PORT> '

# 5. From a NEW terminal, log in on the new port. Keep the old sessions open.
ssh -p <SSH-PORT> <YOUR-USERNAME>@<SERVER>

# 6. Only after that works: keep just the new port, apply again, and close 22.
echo 'Port <SSH-PORT>' | sudo tee /etc/ssh/sshd_config.d/01-port.conf
sudo sshd -t
sudo systemctl daemon-reload && sudo systemctl restart ssh.socket    # or: sudo systemctl restart ssh
sudo ufw delete allow 22/tcp
```

Restarting the socket does not drop sessions that are already open.

Verify:

```bash
sudo ss -tlnp | grep -E ':22 |:<SSH-PORT> '     # only the new port, on IPv4 and IPv6
systemctl show ssh.socket -p Listen            # on Ubuntu: the same answer from systemd
sudo ufw status verbose                        # 22 is gone, the new port is there
```

If a file exists under `/etc/systemd/system/ssh.socket.d/`, `sshd -T` can show a port that is not the real one, because it reads the SSH config and the socket reads the other file. Trust `ss -tlnp`.

If fail2ban is installed, tell it about the new port (section 9.1).

### 5.4 No root login over SSH

What: Nobody can log in as root over SSH.

Why: Attackers always try root, because it always exists.

How: Add to `/etc/ssh/sshd_config.d/00-hardening.conf`:

```
PermitRootLogin no
```

```bash
sudo sshd -t && sudo systemctl restart ssh
```

Verify:

```bash
sudo sshd -T | grep -i permitrootlogin     # permitrootlogin no
ssh -p <SSH-PORT> root@<SERVER>            # must fail
```

### 5.5 Allow only named users

What: A list of the users who may log in over SSH.

Why: If a service account ever gets a login shell or a key by mistake, SSH still refuses it.

How: Add to `/etc/ssh/sshd_config.d/00-hardening.conf`:

```
AllowUsers <YOUR-USERNAME>
# For several admins, use a group instead:
# AllowGroups ssh-users
```

```bash
sudo sshd -t && sudo systemctl restart ssh
```

Verify:

```bash
sudo sshd -T | grep -i allowusers
```

Then open a new session as your user before you close the old one.

## 6. Phase 4: A second factor for SSH

Recommended, and required if SSH can be reached from the public internet. After this phase a login needs your key and a six-digit code from your phone.

If SSH is reachable only over a private network, you may decide that a key with a passphrase is enough. Make that a decision you write down, not an accident.

Skipping the second factor is reasonable when all three of these are true: SSH is reachable only over a private network (section 7.1), each key is tied to one source address with `from=` in `authorized_keys` (section 5.1), and the logins must run unattended, so nobody is there to type a code. If any of the three stops being true, add the second factor.

Keep two SSH sessions open during this phase. A mistake in the login config locks out every new session.

### 6.1 One-time codes (TOTP)

What: A six-digit code that changes every 30 seconds, from an app such as Aegis, 1Password, or Google Authenticator. SSH asks for it after it has accepted your key.

Why: If your key is stolen, the thief still needs your phone.

How:

```bash
# 1. Install the module
sudo apt install libpam-google-authenticator

# 2. As your own user (not root), create the secret
google-authenticator
```

Answer the questions like this:

| Question | Answer |
|---|---|
| Time-based tokens? | y |
| (Scan the QR code with your app now. If it asks, type a code from the app to confirm. Save the emergency codes in your password manager.) | |
| Update your `.google_authenticator` file? | y |
| Disallow multiple uses of the same token? | y |
| Increase the window from 3 codes to 17? | n. A wider window makes codes easier to guess. Say yes only if the server clock is unreliable. |
| Enable rate limiting? | y |

```bash
# 3. Change the SSH login rules: ask for the code, and do not ask for the account password.
#    The key is the first factor. The code is the second.
sudo sed -i 's/^@include common-auth/#@include common-auth/' /etc/pam.d/sshd
grep -q pam_google_authenticator /etc/pam.d/sshd || \
  sudo sed -i '/^#@include common-auth/a auth required pam_google_authenticator.so' /etc/pam.d/sshd
grep -nE 'common-auth|google_authenticator' /etc/pam.d/sshd
# Expect two lines: the include with a # in front, and the new line right below it.

# 4. Tell SSH to require the key AND the code. In 00-hardening.conf, change the
#    KbdInteractiveAuthentication line from section 5.2 to yes, and add the other two lines:
#
#      KbdInteractiveAuthentication yes
#      UsePAM yes
#      AuthenticationMethods publickey,keyboard-interactive

# 5. Check and apply
sudo sshd -t && sudo systemctl restart ssh
```

Apply steps 3 and 4 together. With step 3 alone nothing changes. With step 4 alone, SSH asks for the account password as the second factor.

Verify: Open a new session. SSH accepts your key and then asks for a verification code.

```bash
sudo sshd -T | grep -iE 'authenticationmethods|kbdinteractive'
# authenticationmethods publickey,keyboard-interactive
# kbdinteractiveauthentication yes
```

Notes:

- Every user who logs in needs their own `google-authenticator` setup. A user without one cannot log in.
- Codes depend on the clock. Check that time sync is on: `timedatectl | grep synchronized`.
- Emergency codes: the setup printed five. Each works once. If you lose the phone and the codes, log in on the provider's console and run `mv ~/.google_authenticator ~/.google_authenticator.disabled`, then set it up again.
- A hardware security key is a stronger choice. Create the key with `ssh-keygen -t ed25519-sk`. The touch on the hardware key is the second factor, and you can skip the code setup.
- Scripts cannot type a code. If another machine must log in on its own, give it its own user and key with narrow rights, and exempt only that user. Do not remove the second factor for people. Put the exception in a file of its own, and add the user to `AllowUsers`:
  ```
  # /etc/ssh/sshd_config.d/90-match-deploy.conf
  Match User deploy
      AuthenticationMethods publickey
  ```
  Check it with `sudo sshd -T -C user=deploy,host=x,addr=127.0.0.1 | grep -i authenticationmethods`.
- An open SSH master connection (`ControlMaster` with `ControlPersist` in the client config) lets new sessions skip the login, including the code, for as long as it stays open. Keep `ControlPersist` short on machines that other software can use.

### 6.2 Why AuthenticationMethods matters

What: `AuthenticationMethods publickey,keyboard-interactive` tells SSH that a login needs every method in the list.

Why: Without this line, SSH accepts any one method that is turned on. A key alone would be enough, or the code prompt alone. With the line, a login needs the key and then the code.

Verify:

```bash
sudo sshd -T | grep -i authenticationmethods
```

## 7. Phase 5: Lock down access

Each step here reduces what an attacker can reach or do.

### 7.1 Allow SSH only from the private network

What: Replace the public SSH rule in UFW with one that only accepts SSH on the VPN interface.

Why: Public traffic to the SSH port now hits the default deny. An attacker who knows the port still cannot reach it.

How:

```bash
sudo ufw allow in on tailscale0 to any port <SSH-PORT> proto tcp
# Log in over the private network in a new terminal to prove it works, THEN remove the public rule:
sudo ufw delete allow <SSH-PORT>/tcp
```

Verify:

```bash
sudo ufw status verbose
# <SSH-PORT>/tcp on tailscale0     ALLOW IN    Anywhere

# From a network outside your private network:
nc -vz <PUBLIC-IP> <SSH-PORT>      # must time out
```

The simplest way is at the edge firewall: do not allow the SSH port there at all (section 4.1). Doing both is fine.

### 7.2 Fewer login attempts per connection

What: `MaxAuthTries` limits how many times one connection may try to log in. `LoginGraceTime` limits how long it may take.

Why: The defaults are 6 tries and 2 minutes. Lower values give an attacker less room, and free up stuck connections sooner. With a second factor (section 6), the whole login must finish within `LoginGraceTime`, typing the code included.

How: Add to `/etc/ssh/sshd_config.d/00-hardening.conf`:

```
MaxAuthTries 3
LoginGraceTime 30
```

```bash
sudo sshd -t && sudo systemctl restart ssh
```

Verify:

```bash
sudo sshd -T | grep -iE 'maxauthtries|logingracetime'
```

### 7.3 Drop dead connections

What: The server checks every few minutes that the client still answers, and closes the session if it does not.

Why: It cleans up sessions whose client has gone away, for example a laptop that lost its network. It does not close a session that is idle but still connected. An unlocked laptop with an open session stays logged in. Lock your screen. If you want idle sessions closed as well, OpenSSH 9.2 and later has `ChannelTimeout`, for example `ChannelTimeout session=30m`.

How: Add to `/etc/ssh/sshd_config.d/00-hardening.conf`:

```
ClientAliveInterval 300
ClientAliveCountMax 2
# Closes the session after about 10 minutes without an answer from the client.
```

```bash
sudo sshd -t && sudo systemctl restart ssh
```

Verify:

```bash
sudo sshd -T | grep -i clientalive
```

### 7.4 Turn off forwarding you do not use

What: SSH can forward graphical programs (X11), network ports, and your key agent. Turn off the ones you do not use.

Why: Forwarding lets a session reach further than the server itself. Each kind you leave on is something a hijacked session can use.

How: Add to `/etc/ssh/sshd_config.d/00-hardening.conf`:

```
X11Forwarding no
AllowAgentForwarding no
# Set this to no only if you never use SSH tunnels (ssh -L):
# AllowTcpForwarding no
```

```bash
sudo sshd -t && sudo systemctl restart ssh
```

Verify:

```bash
sudo sshd -T | grep -iE 'x11forwarding|allowagentforwarding|allowtcpforwarding'
```

If you reach internal services through a tunnel, for example `ssh -L 5432:127.0.0.1:5432 <SERVER>` for a database, keep `AllowTcpForwarding yes`.

Agent forwarding is what lets git on the server use a key from your own computer. If you still use git over SSH that way, `AllowAgentForwarding no` breaks it. Move those remotes to HTTPS first (on GitHub, `gh auth setup-git` sets that up), then turn it off.

### 7.5 Modern encryption only

What: Limit the encryption algorithms SSH offers to modern ones.

Why: The default list still includes old algorithms, kept for old clients. Security scanners flag them, and you do not need them.

How: Add to `/etc/ssh/sshd_config.d/00-hardening.conf`:

```
HostKeyAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
PubkeyAcceptedAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256
```

```bash
sudo sshd -t && sudo systemctl restart ssh
```

These lists were tested on OpenSSH 9.6 (Ubuntu 24.04). Two things to know:

- SSH rejects the whole config if a list names an algorithm it does not know. `sshd -t` catches this. Do not copy lists from a guide written for a newer version.
- On OpenSSH 9.9 or later, put `mlkem768x25519-sha256` first in `KexAlgorithms`. It is the newer key exchange that resists future quantum computers. Check what your version supports with `ssh -Q kex`.

Verify (from another machine):

```bash
pipx install ssh-audit
ssh-audit -p <SSH-PORT> <SERVER>
# Mostly green. Read the advice for anything red.
```

Very old SSH clients may fail to connect after this. Update the client.

### 7.6 Make SSH listen only on the private network address

What: SSH listens on the VPN address only, not on every address.

Why: A second lock. If the firewall is ever turned off by mistake, SSH still does not exist on the public address.

This step has the highest lockout risk in the playbook. If the VPN does not come up, SSH is gone and the provider's console is the only way in. It is optional if section 4.1 or section 7.1 already keeps SSH private. Before you do it:

1. Turn off key expiry for this server (section 4.2).
2. Check that the VPN starts at boot and has survived at least one reboot:
   ```bash
   systemctl is-enabled tailscaled    # enabled
   tailscale status
   ```
3. Have the provider's console open.
4. Keep two SSH sessions open.

How:

```bash
TS4=$(tailscale ip -4)
TS6=$(tailscale ip -6)
printf 'ListenAddress %s\nListenAddress %s\n' "$TS4" "$TS6" | sudo tee /etc/ssh/sshd_config.d/02-listen.conf
sudo sshd -t
```

Apply it the way your system needs (section 5.3):

```bash
# Ubuntu 24.04 (ssh.socket active):
sudo systemctl daemon-reload && sudo systemctl restart ssh.socket

# Debian, Raspberry Pi OS (ssh.socket inactive):
sudo systemctl restart ssh
```

On Ubuntu 24.04 the socket can bind an address that does not exist yet (`systemctl show ssh.socket -p FreeBind` says yes), so SSH still starts when the VPN comes up late. On systems where SSH opens its own port, SSH fails to start if the VPN address is missing at that moment. On those systems prefer section 7.1.

Verify:

```bash
sudo ss -tlnp | grep ':<SSH-PORT> '
# Only the VPN addresses. No 0.0.0.0 and no [::].
```

Then open a new session over the private network and complete a full login before you close the old one.

### 7.7 Remove services you forgot or do not need

What: Find and remove services that have no reason to run on a server but listen anyway.

Why: Every running service is something to attack. The dangerous ones are those you did not install on purpose or have forgotten. Section 4.4 finds them. This section removes them.

User services that keep running. A service started with `systemctl --user` keeps running after logout if "lingering" is on for that user. It does not show in the normal service list.

```bash
systemctl --user list-units --type=service     # run as that user
ls /var/lib/systemd/linger/                    # users with lingering on

systemctl --user disable --now <NAME>.service
sudo loginctl disable-linger <USER>            # if nothing else needs it
```

Remote-desktop services. NoMachine, xrdp, VNC, AnyDesk, TeamViewer, and RustDesk give a full graphical login, often with a password, often open to the internet from the moment they are installed. A server managed over SSH does not need them.

```bash
dpkg -l | grep -Ei 'nomachine|xrdp|x11vnc|tigervnc|vino|anydesk|teamviewer|rustdesk'
sudo ss -tulnp | grep -E ':4000|:3389|:590[0-9]'

sudo apt-get purge -y <PACKAGE>
sudo ufw status numbered                       # delete the rules that went with it
```

Network discovery (avahi, mDNS, UDP port 5353). It announces the server on the local network. A VPS does not need it. Note that a scan of TCP ports alone will not see it.

```bash
sudo systemctl disable --now avahi-daemon.service avahi-daemon.socket
```

Verify:

```bash
sudo ss -tulnp | grep -E '0\.0\.0\.0:|\[::\]:'    # the ports are gone
dpkg -l | grep -Ei 'nomachine|xrdp|vnc|anydesk|teamviewer|rustdesk'   # empty
```

## 8. Phase 6: OS and kernel hardening

System-wide controls that limit the damage when one process is taken over.

### 8.1 Automatic security updates

What: The system installs security updates by itself, and reboots when an update needs it.

Why: Most servers that get broken into were running software with a known, already fixed bug. Automatic updates close the gap between the fix and your server.

How:

```bash
sudo apt install unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades   # answer Yes
```

Put your own settings in a separate file. Do not edit `50unattended-upgrades`, because a package update can replace it.

```bash
sudo tee /etc/apt/apt.conf.d/52unattended-upgrades-local <<'EOF'
// Reboot when an update needs it (for example a new kernel).
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
// true: reboot even if someone is logged in. false: wait until nobody is.
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";

// Software from other sources is NOT updated unless you list it here.
// Add one line for each extra source you use. These two are common:
Unattended-Upgrade::Origins-Pattern {
        "origin=Docker,label=Docker CE";
        "origin=Tailscale,label=Tailscale";
};

// Remove old kernels and packages nothing needs any more.
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
EOF
```

To find the right `origin` and `label` for a source, run `apt-cache policy` and read the `o=` and `l=` values in its line.

Things to decide:

- The reboot. A new kernel does nothing until the server reboots. With `Automatic-Reboot-WithUsers "true"`, the server reboots at the set time even while you are logged in, and anything running in `tmux` or `screen` stops. With `"false"`, it waits until nobody is logged in. A `tmux` session that is left open counts as logged in, so on a server you work on every day the reboot may never happen. If you choose `"false"`, check `/var/run/reboot-required` every week and reboot by hand.
- The time. `04:00` is in the server's own time zone, which is often not yours. Check with `timedatectl`.
- What it does not cover. It updates packages from the system's own sources, plus the ones you listed. It does not move you to a new release of the operating system, and it does not update container images (section 10.5).
- On Ubuntu, Ubuntu Pro adds kernel patches that apply without a reboot (Livepatch) and security updates for more packages. It is free for personal use on up to five machines, and paid for business use. Check with `pro status`. To attach without the token showing on the command line or in shell history, put it in a file that only root can read, as one line `token: <TOKEN>`, run `sudo pro attach --attach-config <FILE>`, and delete the file afterwards.

Verify:

```bash
systemctl is-enabled unattended-upgrades                       # enabled
apt-config dump | grep -E 'Unattended-Upgrade::(Automatic-Reboot|Origins-Pattern|Allowed-Origins)'
sudo unattended-upgrade --dry-run --debug 2>&1 | tail -20
ls /var/run/reboot-required 2>&1                               # "No such file" is the good result
uname -r; ls /boot/vmlinuz-* | sort -V | tail -1               # running kernel, and newest installed kernel
```

### 8.2 AppArmor

What: AppArmor gives each program a profile that says which files and network features it may use. The limits apply even when the program runs as root.

Why: A service that is taken over stays inside its profile. Docker applies a default profile to every container.

How: AppArmor is on by default on Ubuntu and Debian. Check it:

```bash
sudo aa-status | head -5                   # "apparmor module is loaded" and a count of profiles
sudo systemctl is-active apparmor          # active
sudo aa-status | grep docker-default       # present when Docker is running containers
```

Verify: the commands above. If AppArmor is off, see section 13 for your system.

### 8.3 Kernel settings: network

What: Kernel settings that refuse odd or forged network packets.

| Setting | What it does | Why |
|---|---|---|
| `net.ipv4.tcp_syncookies = 1` | Keeps accepting connections during a flood of fake connection requests | Protects against a common denial-of-service attack |
| `net.ipv4.conf.all.rp_filter = 1` | Drops packets that claim a source address they could not have come from | Blocks forged addresses |
| `accept_source_route = 0` | Refuses packets that carry their own route | An old feature, used to get around routing rules |
| `accept_redirects = 0` | Ignores messages that tell the server to use a different route | Blocks traffic hijacking |
| `send_redirects = 0` | Does not send such messages | A server is not a router |
| `log_martians = 1` | Logs packets with impossible addresses | Lets you see forgery attempts |
| `icmp_echo_ignore_broadcasts = 1` | Ignores pings sent to a whole network | Stops the server being used to flood others |

How:

```bash
sudo tee /etc/sysctl.d/99-network-hardening.conf <<'EOF'
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
EOF
sudo sysctl --system
```

UFW undoes one of these. UFW applies its own settings file when it starts, after the system has applied yours, and that file sets `log_martians` to 0. Fix it in UFW's file:

```bash
sudo sed -i 's#^net/ipv4/conf/all/log_martians=0#net/ipv4/conf/all/log_martians=1#' /etc/ufw/sysctl.conf
sudo sed -i 's#^net/ipv4/conf/default/log_martians=0#net/ipv4/conf/default/log_martians=1#' /etc/ufw/sysctl.conf
sudo ufw reload
```

Verify:

```bash
sysctl net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter net.ipv4.conf.all.send_redirects \
  net.ipv4.conf.all.log_martians net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.accept_source_route \
  net.ipv6.conf.all.accept_source_route
```

Check again after the next reboot. Settings that another tool resets are easy to miss.

### 8.4 Kernel settings: files

What: Kernel settings that block a family of tricks with links and shared folders such as `/tmp`.

| Setting | What it does |
|---|---|
| `fs.protected_hardlinks = 1`, `fs.protected_symlinks = 1` | A user cannot use links in shared folders to make a privileged program write the wrong file |
| `fs.protected_fifos = 1`, `fs.protected_regular = 1` | The same idea for pipes and plain files in shared folders |
| `fs.suid_dumpable = 0` | Privileged programs do not write their memory to disk when they crash |

How:

```bash
sudo tee /etc/sysctl.d/99-fs-hardening.conf <<'EOF'
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 1
fs.protected_regular = 1
fs.suid_dumpable = 0
EOF
sudo sysctl --system
```

On Ubuntu, the crash reporter (apport) sets `fs.suid_dumpable` back to 2 at boot. A server does not need it:

```bash
sudo systemctl disable --now apport
sudo sed -i 's/^enabled=1/enabled=0/' /etc/default/apport
```

Verify:

```bash
sysctl fs.protected_hardlinks fs.protected_symlinks fs.protected_fifos fs.protected_regular fs.suid_dumpable
```

A value of 2 for `fs.protected_regular` or `fs.protected_fifos` is stricter than 1 and is fine.

### 8.5 Kernel settings: hide kernel details

What: Hide kernel memory addresses and logs from normal users, and turn off a kernel feature that normal users do not need.

| Setting | What it does | Why |
|---|---|---|
| `kernel.kptr_restrict = 2` | Hides kernel memory addresses from everyone | Many kernel attacks need those addresses |
| `kernel.dmesg_restrict = 1` | Only root can read the kernel log | The log can leak addresses and hardware details |
| `kernel.unprivileged_bpf_disabled = 1` | Normal users cannot load BPF programs | BPF has been a frequent source of kernel bugs |
| `net.core.bpf_jit_harden = 2` | Hardens the BPF compiler | Makes a known attack technique harder |
| `kernel.randomize_va_space = 2` | Randomizes where programs sit in memory | The default. This line makes sure it stays on. |

About `kernel.unprivileged_bpf_disabled`: 1 turns the feature off and locks the setting until the next reboot. 2 also turns it off, but root can turn it on again. Both protect you. Ubuntu ships with 2.

How:

```bash
sudo tee /etc/sysctl.d/99-kernel-hardening.conf <<'EOF'
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.randomize_va_space = 2
EOF
sudo sysctl --system
```

Verify:

```bash
sudo sysctl kernel.kptr_restrict kernel.dmesg_restrict kernel.unprivileged_bpf_disabled \
  net.core.bpf_jit_harden kernel.randomize_va_space
```

### 8.6 Lock the root password

What: The root account has no usable password.

Why: Nobody can log in as root with a password, on the console or anywhere else. You still become root through sudo.

How:

```bash
# 1. Your own user must be able to use sudo:
sudo -v

# 2. Your own user must have a password, or the provider's console is useless to you:
sudo passwd -S <YOUR-USERNAME>     # the second field must be P

# 3. Then lock root:
sudo passwd -l root
```

Verify:

```bash
sudo passwd -S root      # the second field is L
```

Recovery: the provider's rescue system (section 12.2).

### 8.7 sudo settings

What: Safe defaults for sudo, and no free pass to root.

| Setting | Why |
|---|---|
| `Defaults env_reset` | sudo does not pass your environment to the command. This blocks a family of tricks. |
| `Defaults secure_path=...` | sudo uses a fixed search path, not yours |
| `Defaults use_pty` | Commands run in their own terminal. This blocks a way to inject keystrokes. |
| `Defaults logfile="/var/log/sudo.log"` | Optional. A separate log of every sudo command. |

How: The first three are the default on current Ubuntu and Debian. Check:

```bash
sudo grep -E '^Defaults' /etc/sudoers
```

Add a missing line with `sudo visudo`. Never edit the file directly. `visudo` checks it before saving.

Passwordless sudo. A line with `NOPASSWD: ALL` means that anyone who gets into that account is root at once. Cloud images add it for the first user in `/etc/sudoers.d/90-cloud-init-users`. Raspberry Pi OS installs made before release 6.2 (April 2026) have it too, in a file such as `/etc/sudoers.d/010_pi-nopasswd`. Remove it for people:

```bash
sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d/
sudo visudo -f /etc/sudoers.d/<FILE>      # delete the line, or remove NOPASSWD:
```

Make sure your user has a password first (`sudo passwd <YOUR-USERNAME>`), and keep a root session open while you test `sudo -v` in another one.

If an automated job needs sudo, allow it the exact commands it needs, not `ALL`.

Verify:

```bash
sudo grep -E '^Defaults' /etc/sudoers
sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d/     # empty, or only narrow entries you know
```

### 8.8 Credentials stored on the server

What: List the secrets the server itself holds: SSH keys it uses to reach other machines, access tokens, cloud credentials, and `.env` files. Give each the least access it needs.

Why: Everything above keeps attackers out. This limits what they can do next if one gets in. A server that holds a key with no passphrase, or a token for your whole GitHub account, hands the attacker a second target for free.

How:

```bash
# 1. Private keys and credential files
ls -la ~/.ssh/
grep -rIl 'PRIVATE KEY' ~ 2>/dev/null | grep -v node_modules
ls -la ~/.git-credentials ~/.netrc ~/.npmrc ~/.config/gh/hosts.yml ~/.docker/config.json \
       ~/.aws ~/.config/gcloud ~/.kube 2>/dev/null
find ~ /srv -maxdepth 4 \( -name '.env' -o -name '*.pem' \) -not -path '*/node_modules/*' 2>/dev/null

# 2. Where the server's SSH keys can log in
grep -iE '^\s*(Host|IdentityFile|ControlPersist) ' ~/.ssh/config 2>/dev/null

# 3. Which private keys have no passphrase
for k in ~/.ssh/*; do grep -qI 'PRIVATE KEY' "$k" 2>/dev/null || continue
  ssh-keygen -y -P '' -f "$k" >/dev/null 2>&1 && echo "NO PASSPHRASE: $k" || echo "passphrase:    $k"; done
```

For each one, apply least access:

- Access to GitHub or another code host. Prefer a read-only deploy key for the one repository the server needs. A token or key for your whole account lets an intruder read every repository you can read and push code to them. If the server must use a token, use a fine-grained one, limited to the repositories and permissions it needs. Leave out rights it never uses, such as deleting repositories.
- SSH keys the server uses to log in to other machines. Each one is a path for an intruder. Remove paths you do not need. On the far side, limit what that key may do: a separate user, and a forced command or `restrict` in `authorized_keys` where possible. Do not let a production server log in to your personal computer.
- Cloud credentials and API tokens. Give the least permissions, rotate them, and prefer short-lived credentials over ones that never expire.
- `.env` files. Mode `600`, never readable by others, never committed.
- Mail "app passwords". Treat them as full account passwords. They skip the account's two-factor login by design, and they can usually read the mailbox, not only send. Since a mailbox receives password-reset links, a leaked one can take over other accounts. Prefer a mail service with a send-only API key.

Secrets in container environment variables. Values passed to a container with `environment:` are stored in plain text in the container's config. Anyone who can talk to the Docker socket can read them, and membership of the `docker` group is the same as root (section 10.2). List which containers carry them, by name only:

```bash
for c in $(docker ps --format '{{.Names}}'); do
  n=$(docker inspect "$c" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
      | cut -d= -f1 | grep -icE '(PASS|PASSWD|PASSWORD|SECRET|TOKEN|KEY|CRED|AUTH|DSN)')
  [ "$n" -gt 0 ] && echo "$c: $n secret-looking variables"
done
```

Where the app supports it, prefer a secret file (mode `600`, mounted into the container) over an environment variable.

Container labels can be read the same way. Reverse proxies are often configured through labels, and a label can hold a login hash or a shared token (for example a basic-auth user list, or a header that the proxy adds). Treat those labels as secrets: do not print them, and prefer the proxy's file-based config for them.

Two habits:

- Print names, never values. When you audit or log secrets, list the variable names. Do not try to hide values with a pattern. A pattern always misses a case, and one miss writes a live secret into a log or a chat that you must then treat as leaked.
- Create secret files private from the start. A script that writes a backup or a key should set `umask 077` before it creates the file. Creating the file first and running `chmod 600` afterwards leaves a moment when others can read it. Database backups are the common case:

  ```bash
  ( umask 077
    pg_dump ... | gzip > "$BACKUP_DIR/dump-$(date +%Y%m%d-%H%M%S).sql.gz" )
  ```

Verify:

```bash
ls -la ~/.ssh/                                # private keys are 600, and you can say what each one is for
grep -iE '^\s*(Host|IdentityFile) ' ~/.ssh/config   # every entry is a target you intend
find <BACKUP-DIR> -type f ! -perm 600         # no output is the good result
```

Example: a server held an SSH key that its `~/.ssh/config` mapped to `github.com`, and the key belonged to the owner's personal account. A break-in on that server would have exposed every repository the owner could reach, and allowed pushes to them. The fix was a read-only deploy key for the one repository the server needed.

### 8.9 Swap and memory limits

What: A swap file, and memory limits on the things most likely to use too much.

Why: This is about staying up, which is part of security. A server with no swap goes straight from "low on memory" to the kernel killing processes, and the kernel often picks the wrong one. A server that keeps running out of memory is as unavailable as one that was attacked.

How:

```bash
# A swap file. 4G to 8G is enough. It is a cushion, not extra memory to plan with.
sudo fallocate -l 8G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

Raspberry Pi OS manages its own swap. Leave it as it is.

Optional: zswap compresses memory pages before they go to the swap file, which makes swapping much faster. It needs a swap file to work. Turn it on with kernel options in `/etc/default/grub` (`zswap.enabled=1 zswap.compressor=zstd`), then run `sudo update-grub` and reboot. On many cloud images a file in `/etc/default/grub.d/` (for example `50-cloudimg-settings.cfg`) sets `GRUB_CMDLINE_LINUX_DEFAULT` again and wins over `/etc/default/grub`, so options put only in the main file never take effect. There, put them in a file that sorts later, such as `/etc/default/grub.d/99-zswap.cfg` with the line `GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT zswap.enabled=1 zswap.compressor=zstd"`. After `sudo update-grub`, check that the options are in `/boot/grub/grub.cfg`, and after the reboot that they are in `/proc/cmdline`. On kernels before 6.18 you can also choose the memory pool with `zswap.zpool=zsmalloc`. From 6.18 that option is gone, and the kernel always uses that pool.

How eagerly to swap (`vm.swappiness`) depends on the work:

| Workload | Value | Why |
|---|---|---|
| Web apps and databases, with zswap on | `100` | Swapping to compressed memory is cheap |
| Web apps and databases, no zswap | `60` (the default) | Swapping to disk is slow |
| Live audio or video | `10` | Swapping in the middle of a call causes glitches. Swap is only an emergency reserve. |

Before you fix an out-of-memory problem, find out what was killed and where it lived. This decides which limit helps.

```bash
sudo journalctl -k --since "14 days ago" --grep "Out of memory|Killed process" --no-pager | tail -20
```

Each record names a memory group (`task_memcg`):

| The group contains | The process lived in | Fix |
|---|---|---|
| `/system.slice/docker-<id>.scope` | A container | A memory limit on that container (section 10.11) |
| `/user.slice/user-<uid>.slice/` | A login session: tmux, an editor's remote server, a development server | A limit on that user's sessions (below) |
| `global_oom` | Nothing hit its own limit. The whole server ran out. | Both, plus swap |

Limit a user's sessions. On a server where someone also logs in to work, that work has no limit by default and can push production out of memory.

```bash
systemctl show user-$(id -u).slice -p MemoryCurrent         # what the sessions use now
sudo systemctl set-property user-$(id -u).slice MemoryHigh=5G MemoryMax=7G
```

`MemoryHigh` slows the sessions down when they pass it. `MemoryMax` is the hard limit. Past it, the kernel kills something inside the sessions, and containers are not touched. Set `MemoryHigh` above the current use.

Verify:

```bash
swapon --show
cat /sys/module/zswap/parameters/enabled       # Y if you turned zswap on
sysctl vm.swappiness
systemctl show user-$(id -u).slice -p MemoryHigh -p MemoryMax
```

### 8.10 Servers that are also used for development

What: Rules for a server where you also write code, run package installs, or run coding agents.

Why: Editors, their extensions, package installs, and agent tools all run as your user. On a production server, that user can read production secrets and holds the keys in section 8.8. A single bad package then reaches everything. Package attacks have become common: an attacker takes over a popular package, and its install script steals every token it finds.

How:

- Best: keep development off production servers. Use a separate machine, or at least a separate user that cannot read the production folders and is not in the `docker` group.
- Turn off install scripts for packages, and allow them one package at a time:
  ```bash
  npm config set ignore-scripts true
  ```
  pnpm, Yarn, and Bun already block them by default, and npm 12 does too.
- Do not install a version that was published minutes ago. Most bad versions are found and removed within days.
  ```bash
  npm config set min-release-age 7        # days. Needs npm 11.10 or later.
  ```
  In pnpm the setting is `minimumReleaseAge` (in minutes) in `pnpm-workspace.yaml`.
- Install from the lock file only, so that a build cannot pick up a new version by surprise: `npm ci`, or `pnpm install --frozen-lockfile`.
- Turn on dependency alerts for your repositories (for example Dependabot on GitHub), so that you hear about a vulnerable package without having to look.
- Keep the tokens on the server narrow (section 8.8). What an intruder can steal is limited by what is there.

Verify:

```bash
npm config get ignore-scripts        # true
npm config get min-release-age       # 7
```

## 9. Phase 7: Detection and monitoring

By now the server is well protected. This phase helps you notice what gets through.

### 9.1 fail2ban

What: fail2ban watches the logs for repeated failed logins and blocks the source address for a while.

Why: It slows down guessing and keeps logs quiet. It is not your main defence. Keys already make guessing useless.

How:

```bash
sudo apt install fail2ban

sudo tee /etc/fail2ban/jail.local <<'EOF'
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd
banaction          = nftables
banaction_allports = nftables[type=allports]

[sshd]
enabled = true
port    = <SSH-PORT>

# Ban for a week any address that keeps getting banned.
# This jail reads fail2ban's own log FILE, so it must not use the systemd backend.
[recidive]
enabled  = true
backend  = auto
logpath  = /var/log/fail2ban.log
bantime  = 1w
findtime = 1d
maxretry = 3
EOF

sudo systemctl enable --now fail2ban
```

Verify:

```bash
sudo systemctl is-active fail2ban
sudo fail2ban-client status                 # lists sshd and recidive
sudo fail2ban-client status sshd
sudo fail2ban-client status recidive        # "File list" shows /var/log/fail2ban.log
```

Notes:

- A count of zero is normal. On a server that accepts only keys, scanners are dropped before they can try a password, so no failure is logged. If SSH is private, there is nothing to ban at all. That is the good result.
- The filter's `journalmatch` looks wrong and is not. On Ubuntu 24.04, `sudo fail2ban-client get sshd journalmatch` prints `_SYSTEMD_UNIT=sshd.service + _COMM=sshd`, while the service is called `ssh.service`. The `+` means "or", so the second part matches every message from the `sshd` program. Leave it.
- Newer OpenSSH versions (9.8 and later) handle logins in a program named `sshd-session`. Older fail2ban filters look only for `sshd` and then see nothing. fail2ban 1.1.1 fixes this, and so do the fail2ban packages in Debian 13 and Ubuntu 26.04. If you installed fail2ban another way, do not guess. Run the test below.
- fail2ban can also lengthen the ban for repeat offenders without the second jail: set `bantime.increment = true` in `[DEFAULT]`. Its developers now prefer that over `recidive`. Use one or the other.
- A ban does not protect containers. fail2ban blocks traffic to the host. Traffic to a published container port takes another path (section 10.12) and is not blocked. Protect web logins at the reverse proxy.

Prove it works. Reading the config cannot tell a working jail from a dead one. From a second machine, and not through your only way in, make two failed logins and watch the counter:

```bash
# On the server: note the numbers
sudo fail2ban-client status sshd | grep -E "Currently failed|Total failed"

# From ANOTHER machine: two rejected attempts, safely below maxretry
for i in 1 2; do ssh -o BatchMode=yes -o ConnectTimeout=6 -p <SSH-PORT> nosuchuser@<SERVER> true; done

# On the server: the counter must have gone up
sudo fail2ban-client status sshd | grep -E "Currently failed|Total failed"
```

### 9.2 Check who logged in

What: Look at the login history for anything you do not expect.

Why: You cannot prevent every break-in, but you can notice one.

How:

```bash
last -a -n 50                       # recent logins and where they came from
sudo lastb -a -n 50                 # failed logins
# Debian 13 and Ubuntu 26.04 dropped these two commands. Use:
#   wtmpdb last          (package wtmpdb)
#   sudo lslogins --failed

# Ubuntu:
sudo grep -hE 'Accepted|Failed|Invalid' /var/log/auth.log | tail -100
# Debian, Raspberry Pi OS (and any system without /var/log/auth.log):
sudo journalctl -t sshd -t sshd-session --since "-30d" | grep -E 'Accepted|Failed|Invalid' | tail -100
```

Do this monthly, after a long trip, and any time something feels wrong.

Verify: Every source address is one you know. If an unknown address logged in, treat it as a break-in: keep the logs, cut the server off, and rotate every secret it held.

### 9.3 ssh-audit

What: A scanner that grades the encryption settings of your SSH server.

How (from another machine):

```bash
pipx install ssh-audit
ssh-audit -p <SSH-PORT> <SERVER>
```

Verify: Mostly green after section 7.5. Read the advice for anything yellow or red.

### 9.4 lynis

What: A scanner that checks the whole system against a security baseline and prints suggestions.

How:

```bash
sudo apt install lynis
sudo lynis audit system
```

Verify: Read the suggestions and apply the ones that make sense for your server. Run it again after big changes and compare.

### 9.5 Keep logs long enough

What: Keep at least 30 days of logs, without letting them fill the disk.

How: On Ubuntu, `/var/log/auth.log` is kept for four weeks by default. That is enough for most cases. Limit the size of the system journal:

```bash
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=500M\n' | sudo tee /etc/systemd/journald.conf.d/size.conf
sudo systemctl restart systemd-journald
```

Verify:

```bash
journalctl --disk-usage
```

### 9.6 Optional: auditd

What: The kernel's audit system. It records events such as program starts and file access, by rules you choose.

Why: After a break-in, these records show what happened.

How:

```bash
sudo apt install auditd audispd-plugins
sudo systemctl enable --now auditd
```

Verify:

```bash
sudo systemctl is-active auditd
sudo auditctl -l        # the active rules
```

It writes a lot. It is worth it only if someone reads the output.

### 9.7 Optional: debsums

What: Checks that the files of installed packages still match what the package shipped.

How:

```bash
sudo apt install debsums
sudo debsums --changed
```

Verify: No output on a clean system. Any file listed is worth a look. It may be a change you made, or a file someone tampered with.

## 10. Phase 8: Docker

Skip this phase if you do not run Docker.

### 10.1 Never expose the Docker daemon on the network

What: Docker can accept commands over a network port (2375 or 2376). Do not turn that on.

Why: Anyone who can reach that port controls Docker, and controlling Docker means being root on the host.

How: By default Docker listens only on a local socket file, `/var/run/docker.sock`. Check that `/etc/docker/daemon.json` and the Docker service have no `tcp://` address.

Verify:

```bash
sudo ss -tlnp | grep -E ':2375|:2376'       # no output
```

### 10.2 The docker group is root

What: A user in the `docker` group can run Docker without sudo. That user can start a container that mounts the whole host disk, and so become root.

Why: Membership of the group is the same as root access. Give it only to accounts you trust completely.

How: On a server where you are the only admin, this is an acceptable trade-off. Know that it also means: anything that runs as your user can become root.

Verify:

```bash
getent group docker       # only accounts you trust completely
```

### 10.3 Do not publish container ports on every address

What: `ports: "5432:5432"` publishes the port on every address of the server, and UFW does not stop it. Always give an address.

Why: This is the most common way a database ends up open to the internet.

How:

```yaml
# docker-compose.yml
services:
  postgres:
    ports:
      - "127.0.0.1:5432:5432"     # this machine only. Reach it through an SSH tunnel.
```

If a service is only used by other containers, do not publish a port at all. Containers on the same Docker network reach each other by service name.

Your defences, in order:

1. Bind to `127.0.0.1`, as above. This is the main control. It stops the exposure at the source.
2. The edge firewall (section 4.1). It blocks any published port you did not allow, even one added by a forgotten container.
3. The DOCKER-USER rules (section 10.12). They do the same on the server itself.

Do not set `"iptables": false` in Docker's config to solve this. Docker's own documentation warns that it will likely break container networking.

You can also make `127.0.0.1` the default for published ports that give no address:

```json
{
  "ip": "127.0.0.1",
  "default-network-opts": { "bridge": { "com.docker.network.bridge.host_binding_ipv4": "127.0.0.1" } }
}
```

Put this in `/etc/docker/daemon.json`. The first line covers Docker's default network. The second covers the networks that Compose creates, when they are created. The reverse proxy must then publish its ports with an explicit address, such as `"0.0.0.0:443:443"`.

Some services need a public port of their own, for example a media server for calls. Publish it on purpose, and allow it at the edge firewall and in the DOCKER-USER rules.

Verify:

```bash
docker ps --format '{{.Names}}: {{.Ports}}' | grep -E '0\.0\.0\.0|\[::\]'    # only ports you mean to be public
sudo ss -tulnp | grep -E '0\.0\.0\.0:|\[::\]:'                               # TCP and UDP, IPv4 and IPv6
```

Then test from outside the server (section 11).

### 10.4 Keep Docker's AppArmor profile on

What: Docker applies an AppArmor profile named `docker-default` to every container.

Why: A process that is root inside a container is still held back by the profile.

Verify:

```bash
sudo aa-status | grep docker-default
docker inspect <CONTAINER> --format '{{.AppArmorProfile}}'     # docker-default
```

Do not run containers with `--privileged` or `apparmor=unconfined` unless you know exactly why.

### 10.5 Pin image versions, and update them on a schedule

What: Name an exact version for each image. Then update that version on purpose and often.

Why: An image tagged `latest` can change under you. But a pinned version only helps if you move it. A database pinned a year ago has missed a year of security fixes. Pinning with no update routine freezes the bugs in place.

How:

```yaml
image: postgres:17.6           # an exact version
```

Then choose one way to keep it current:

- A tool that opens update requests for you, such as Renovate or Dependabot. It reads your Compose files and Dockerfiles.
- A monthly reminder to check each image for a new patch version, update the tag, and redeploy.
- For a low-risk service, a tag that follows patch releases (for example `postgres:17`), plus a scheduled `docker compose pull && docker compose up -d`.

Images you build yourself need the same care. Rebuild them regularly so they pick up fixes in their base image.

Verify:

```bash
docker ps --format '{{.Image}}' | sort -u | while read -r i; do
  printf '%s  built %s\n' "$i" "$(docker image inspect "$i" --format '{{.Created}}' | cut -c1-10)"
done
# No "latest" on long-running services, and no build date that is many months old.
```

### 10.6 Keep admin pages off the public internet

What: A reverse proxy (Traefik, Caddy, nginx) gives your apps HTTPS. HTTPS is encryption. It is not a login. An admin page behind the proxy can be reached by anyone, and only the app's own login protects it. Put a network gate in front.

Why: App logins get guessed, have bugs, or still use a default password. A page that only you use has no reason to be reachable by everyone. Public endpoints, such as webhooks and the site itself, must stay open. So split them into separate routes, and lock only the admin one.

How (Traefik labels):

```yaml
labels:
  - "traefik.enable=true"

  # Public route, for example webhooks. Open to everyone.
  - "traefik.http.routers.app-webhook.rule=Host(`hooks.example.com`)"
  - "traefik.http.routers.app-webhook.entrypoints=websecure"
  - "traefik.http.routers.app-webhook.tls.certresolver=letsencrypt"

  # Admin route. Only your own addresses may reach it.
  - "traefik.http.routers.app-admin.rule=Host(`app.example.com`)"
  - "traefik.http.routers.app-admin.entrypoints=websecure"
  - "traefik.http.routers.app-admin.tls.certresolver=letsencrypt"
  - "traefik.http.routers.app-admin.middlewares=admin-allowlist"
  - "traefik.http.middlewares.admin-allowlist.ipallowlist.sourcerange=203.0.113.4/32"
```

- `sourcerange` holds your fixed address or addresses.
- No fixed address? Put a login in front at the proxy instead, with a forward-auth service such as Authelia, tinyauth, or oauth2-proxy.
- In the app as well: turn on two-factor login, make sure the first-run setup page is closed, and turn off features you do not use (for n8n, `N8N_PUBLIC_API_DISABLED=true`).
- Public endpoints that must stay open should check each request themselves, for example with a signed token.

Verify:

```bash
# From a network that is not on the list:
curl -sI https://app.example.com/        # 403 from the proxy
curl -sI https://hooks.example.com/      # an answer from the app, not 403
```

### 10.7 Data at rest and backups

What: Two things that matter most when you hold real data: the app's encryption key, and backups that live somewhere else.

Why: Hardening lowers the chance of a break-in. Backups limit the damage from everything else: a break-in, a deleted volume, a dead disk. The failure that hurts most is finding that the only copy of the data is gone.

How:

- Know where the app keeps its encryption key, and back it up apart from the data. n8n, for example, encrypts saved credentials with a key. It creates one on first start and stores it in its data folder, unless you set `N8N_ENCRYPTION_KEY` yourself. If you lose the key, the saved credentials cannot be read.
- Know where the data lives:
  ```bash
  docker volume ls
  docker inspect <CONTAINER> --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}'
  ```
- Back up on a schedule, encrypted, to another place. A backup that lives only on the same server is lost with it.
  ```bash
  # Example: an encrypted database dump
  ( umask 077
    docker exec <DB-CONTAINER> pg_dump -U <USER> <DB> | gzip \
      | gpg --encrypt --recipient <YOUR-KEY> > /backups/db-$(date +%F).sql.gz.gpg )
  # then copy /backups to other storage, for example with rclone or restic
  ```
  For anything beyond a small setup, use restic or borg. They encrypt, save space, and keep history.
- Test a restore. A backup you have never restored is a hope. Every few months, load the latest backup into a scratch database and check the data.

Verify:

```bash
ls -lh /backups/                    # recent files exist, mode 600
# The copy in the other place is current (rclone lsl, restic snapshots).
# The last restore test worked, and you know its date.
```

### 10.8 Behind a CDN: accept web traffic only from the CDN

What: When your sites sit behind a CDN such as Cloudflare, visitors talk to the CDN and the CDN talks to your server. Anyone who learns your server's address can still connect to it directly and skip the CDN's protection. Close that door: accept ports 80 and 443 only from the CDN's address ranges.

Why: The CDN hides your server's address in DNS, but addresses leak, through old DNS records, certificate logs, and mail headers. Once the address is known, direct traffic gets none of the filtering you set up at the CDN.

How:

At the edge firewall (section 4.1), set the source of the 80 and 443 rules to the CDN's ranges. Cloudflare publishes its ranges at `https://www.cloudflare.com/ips-v4` and `https://www.cloudflare.com/ips-v6`. Get the current list from there. Do not copy it from a guide, because it changes.

At the proxy, as a second layer, in case the firewall rule is ever wrong. The proxy sees the CDN's address as the source, so a plain address list works. For Traefik, define it once in a dynamic config file and attach it to the entry point, so every route is covered:

```yaml
# dynamic/cdn-only.yml
http:
  middlewares:
    cdn-only:
      ipAllowList:
        sourceRange:
          - <CDN-RANGE-1>
          - <CDN-RANGE-2>
          # the full IPv4 and IPv6 list
```

```yaml
# traefik.yml (static config)
entryPoints:
  websecure:
    address: ":443"
    http:
      middlewares:
        - "cdn-only@file"
```

Notes:

- An address list proves that traffic came through the CDN. It does not prove it came through your account. Another customer of the same CDN can point their own setup at your server. For stronger proof, use the CDN's client certificates (Cloudflare calls this Authenticated Origin Pulls, with a certificate for your own zone), or a tunnel (Cloudflare Tunnel), which needs no open port at all.
- IPv6. If the server has a public IPv6 address and the proxy listens on it, an IPv4-only rule leaves the IPv6 side open. Write rules for both, or publish the proxy on IPv4 only: `"0.0.0.0:443:443"`.
- Port 80. If the CDN redirects to HTTPS at its own edge, your server may not need port 80 at all. Limit it to the CDN like 443, or close it.

Verify, from a machine that is outside both your network and the CDN:

```bash
# Straight to the server, skipping the CDN. Must time out, or return 403:
curl -sS -o /dev/null -w '%{http_code}\n' --resolve app.example.com:443:<SERVER-IP> \
  --connect-timeout 6 https://app.example.com || echo "blocked"
# Through the CDN. Must work:
curl -sI https://app.example.com | head -1
```

### 10.9 Certificates: prefer the DNS method when the server is locked down

What: Let's Encrypt checks that you control a domain before it issues a certificate. The HTTP method needs an incoming request on port 80. The DNS method writes a temporary DNS record. Once the server only accepts traffic from a CDN, prefer the DNS method. It needs no open port.

Why: The HTTP method works only while Let's Encrypt can reach port 80 on your server. Behind a CDN or a tight firewall that is fragile. Renewal can break without any sign, and you find out when the certificate runs out. The DNS method is an outgoing call, so the firewall does not affect it. It also allows wildcard certificates.

How (Traefik with Cloudflare DNS):

```yaml
# traefik.yml (static config)
certificatesResolvers:
  letsencrypt:
    acme:
      email: "you@example.com"
      storage: "/etc/traefik/acme.json"
      dnsChallenge:
        provider: cloudflare
        resolvers: ["1.1.1.1:53"]
```

```yaml
# docker-compose.yml: the token reaches Traefik through its environment
environment:
  - "CF_DNS_API_TOKEN=${CF_DNS_API_TOKEN}"
```

- Give the token the least rights: read the zone and edit DNS records, only for the zones you use.
- Write real values in Traefik's static config file. Placeholders like `${ACME_EMAIL}` are not replaced there.
- `acme.json` holds the private keys of your certificates. Keep it at mode `600`.

Two changes at Let's Encrypt to plan for:

- It no longer sends an email before a certificate expires. That stopped in June 2025. Watch certificate expiry yourself.
- Certificates are getting shorter. The default goes from 90 days to 64 days in February 2027, and to 45 days in 2028. Renewal must be automatic and must work every time.

Verify:

```bash
docker logs <TRAEFIK-CONTAINER> 2>&1 | grep -i 'dns-01' | tail -3
echo | openssl s_client -servername app.example.com -connect app.example.com:443 2>/dev/null \
  | openssl x509 -noout -issuer -enddate
```

### 10.10 Security headers at the proxy

What: Set the browser security headers once at the reverse proxy, for every site.

Why: These headers tell browsers to protect your visitors: always use HTTPS, do not guess file types, do not show the site inside another site's frame. If each service sets its own, they drift apart, and a new service gets none. One definition at the entry point covers every site, now and later.

How (Traefik):

```yaml
# dynamic/security-headers.yml
http:
  middlewares:
    security-headers:
      headers:
        stsSeconds: 31536000         # tell browsers to use HTTPS only, for one year
        contentTypeNosniff: true     # X-Content-Type-Options: nosniff
        frameDeny: true              # X-Frame-Options: DENY
```

```yaml
# traefik.yml: attach it at the entry point so every route gets it
entryPoints:
  websecure:
    http:
      middlewares:
        - "security-headers@file"
```

Notes:

- `frameDeny` blocks all framing. If one site is meant to be embedded, give that route its own headers.
- `stsIncludeSubdomains` and `stsPreload` are left out on purpose. They affect every subdomain of your domain, including ones this server does not serve. Preloading is also very slow to undo. Add them for a domain only when you are sure every subdomain can use HTTPS for good.
- On a new site, start with a short `stsSeconds`, such as 300, and raise it once everything works over HTTPS.

Verify:

```bash
curl -sI https://app.example.com | grep -iE 'strict-transport|x-frame|x-content-type'
```

### 10.11 Memory limits for containers

What: A memory limit for each service.

Why: A container with no limit can use all the memory of the host. The kernel then kills a process of its choice, often one that did nothing wrong. A limit turns "the server falls over" into "one container restarts".

How:

```yaml
services:
  app:
    mem_limit: 3g          # the hard limit. The container is killed past this point.
    mem_reservation: 1g    # the soft target
    restart: unless-stopped
```

Watch real use first, then set the limit above the normal peak. A limit that is too low kills a container that is doing honest work.

```bash
docker stats --no-stream --format '{{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}'
```

Verify:

```bash
docker ps -q | xargs docker inspect --format '{{.Name}} {{.HostConfig.Memory}}'    # 0 means no limit
```

The limits, plus about 1G for the host, should add up to less than the memory of the server. This only helps when the process that runs wild is inside a container. Check the kill records first (section 8.9).

### 10.12 UFW does not cover container ports: use DOCKER-USER

This is the most common false sense of safety on a Docker host. `ufw status` says "deny (incoming)" while every published container port is wide open. There is no error and no log line.

Why it happens. When Docker publishes a port, it adds a rule that rewrites the destination of incoming packets to the container's address. This happens before the kernel decides where a packet goes. The kernel then sees a packet for another address and forwards it. UFW's rules sit on the path for packets addressed to the host itself. Forwarded packets never meet them.

Docker also puts its own forwarding rules ahead of UFW's:

```
-A FORWARD -j DOCKER-USER          first: yours
-A FORWARD -j DOCKER-FORWARD       second: Docker accepts published ports here
-A FORWARD -j ufw-before-forward   third: too late for those packets
```

`DOCKER-USER` is the chain Docker keeps for you. Docker creates it and never changes it. On a fresh install it is empty and does nothing.

The fix: a default-deny in DOCKER-USER. [`scripts/docker-user-firewall.sh`](scripts/docker-user-firewall.sh) installs it. It drops everything that arrives on the public interface for a container, except the ports you list.

```bash
sudo install -m 700 scripts/docker-user-firewall.sh /usr/local/sbin/docker-user-firewall.sh

# The published ports that should be open to the internet:
sudo tee /etc/default/docker-user-firewall <<'EOF'
TCP_PORTS="80,443"
UDP_PORTS=""
EOF

sudo /usr/local/sbin/docker-user-firewall.sh on
sudo /usr/local/sbin/docker-user-firewall.sh status
```

Firewall rules do not survive a reboot by themselves. Install a service that applies them after Docker starts:

```ini
# /etc/systemd/system/docker-user-firewall.service
[Unit]
Description=Default-deny for published Docker ports (DOCKER-USER)
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/docker-user-firewall.sh on
ExecStop=/usr/local/sbin/docker-user-firewall.sh off
TimeoutStartSec=60
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now docker-user-firewall.service
```

If you write your own rules, these are the points that matter. The script follows all of them.

- Do not match on `--dport`. By the time a packet reaches DOCKER-USER, its destination port has been rewritten to the container's port. A rule for `--dport 443` then matches the wrong thing. It lets through any published port that maps to a container's port 443, and it blocks a proxy that publishes 443 to an internal port such as 8443. Match the port the client connected to: `-m conntrack --ctorigdstport 443`.
- Keep your rules in a chain of your own, and add one jump to it from DOCKER-USER. Other tools may also use DOCKER-USER. Never flush it, and never delete rules from it by position.
- Use `RETURN` to let traffic through, not `ACCEPT`. `ACCEPT` skips the rules Docker uses to keep its networks apart.
- Allow replies first (`--ctstate ESTABLISHED,RELATED`). Without that rule, containers cannot get answers to their own outgoing requests.
- Limit the rules to the public interface (`-i <INTERFACE>`). Ports published on `127.0.0.1`, traffic between containers, and the VPN are then left alone.
- End with an explicit `DROP`. Do not rely on the chain's default.
- Pass `-w` to every `iptables` call, so it waits for the lock that Docker holds while it starts.
- In the service, set a start timeout, and give it an `ExecStop`. Without `ExecStop`, stopping the service removes nothing.
- Check the rules, not the service. A service can show "active" with no rules installed. `docker-user-firewall.sh status` checks the rules.

IPv6. By default Docker's networks have no IPv6. A port published on `[::]` is then served by a small helper program on the host, and UFW does filter that traffic. The script installs IPv6 rules when Docker manages the IPv6 firewall, so you stay covered if you turn IPv6 on for a Docker network later.

One UFW setting can delete all of this. If `MANAGE_BUILTINS=yes` is set in `/etc/default/ufw`, a UFW reload deletes every chain it does not own, including Docker's. The default is `no`. Leave it.

Docker's newer firewall mode. From version 29, Docker can use nftables in place of iptables. It is experimental and off by default. In that mode there is no DOCKER-USER chain, and this section does not apply. Check with `docker info | grep -i 'firewall backend'`.

Verify. The only real proof is a test from outside, on a port that your edge firewall allows. If the edge blocks the test, you learn nothing about the host.

```bash
docker run -d --rm --name fwtest -p <EDGE-ALLOWED-PORT>:80 nginx:alpine
# From outside, with the rules off: the port answers. This is the gap.
# From outside, with the rules on:  the port does not answer. This is the fix.
docker rm -f fwtest

sudo iptables -L DU-INBOUND -n -v       # the counter on the DROP rule went up
```

Then check that every real service still answers.

Each server gets its own port list. Do not copy one list to all servers. A server that carries call media needs those ports, and the others must not have them open.

### 10.13 More container settings worth having

What: A short list of settings that limit what a container can do if the app inside it is taken over.

How:

```yaml
services:
  app:
    user: "1000:1000"                  # do not run as root inside the container
    read_only: true                    # the container cannot change its own files
    tmpfs: ["/tmp"]                    # a scratch folder in memory, if the app needs one
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["ALL"]                  # then add back only what the app needs
```

- Do not mount the Docker socket into a container. A container that can talk to `/var/run/docker.sock` controls Docker, and so the host. Mounting it read-only does not help. A reverse proxy that finds its routes through Docker needs some access. Give it that access through a socket proxy that allows only read requests, or configure its routes in files. A read-only proxy still answers container inspect requests, which a reverse proxy needs, and those answers include each container's environment values (section 8.8).
- Limit log size, or container logs will fill the disk. In `/etc/docker/daemon.json`:
  ```json
  { "log-driver": "json-file", "log-opts": { "max-size": "10m", "max-file": "3" } }
  ```
- Keep Docker itself updated. Fixes for container escapes arrive as updates to Docker, containerd, and runc. Section 8.1 shows how to include Docker's package source in automatic updates.

Verify:

```bash
for c in $(docker ps --format '{{.Names}}'); do
  docker inspect "$c" --format '{{.Name}} user="{{.Config.User}}" readonly={{.HostConfig.ReadonlyRootfs}} privileged={{.HostConfig.Privileged}} security_opt={{.HostConfig.SecurityOpt}}'
  docker inspect "$c" --format '{{range .Mounts}}{{println .Source}}{{end}}' | grep -q docker.sock && echo "   mounts the Docker socket"
done
```

## 11. Verification checklist

For a full read-only audit, run [`scripts/audit.sh`](scripts/audit.sh). It writes a log that you, or Claude Code with [`scripts/analyze-prompt.md`](scripts/analyze-prompt.md), can grade against this playbook.

```bash
sudo bash scripts/audit.sh
```

For a quick check by hand:

```bash
sudo sshd -T | grep -Ei '^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|authenticationmethods|allowusers|maxauthtries|x11forwarding) '
sudo ss -tulnp | grep -E '0\.0\.0\.0:|\[::\]:'             # only ports you can name
sudo ufw status verbose                                    # active, deny incoming
sudo fail2ban-client status
apt-config dump | grep -E 'Unattended-Upgrade::Automatic-Reboot'
ls /var/run/reboot-required 2>&1                           # "No such file" is the good result
sudo passwd -S root                                        # L
sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d/         # empty, or entries you know
tailscale status; tailscale funnel status
sudo ss -tlnp | grep -E ':2375|:2376'                      # no output
sudo /usr/local/sbin/docker-user-firewall.sh status        # active, if you run Docker
```

Then test from outside. A server cannot test its own outside reach. A connection from the server to its own public address never leaves the machine, so it does not pass the edge firewall, and Docker's rules treat it differently. Test from a network that is not your own, or from another server:

```bash
nc -vz -w 3 <PUBLIC-IP> <SSH-PORT>     # times out, if SSH is private
nc -vz -w 3 <PUBLIC-IP> 443            # connects, if the site is public
ssh-audit -p <SSH-PORT> <SERVER>       # over the private network
```

Test the IPv6 address as well. For a port you have just closed, also check that the service logged no new connection.

## 12. Recovery: if you lock yourself out

### 12.1 SSH is gone, but the console works

1. Open the provider's web console. At home, connect a keyboard and screen.
2. Log in as your own user, with its password.
3. Look at what changed: `sudo journalctl -u ssh -n 100`, and the files in `/etc/ssh/sshd_config.d/`.
4. Restore the backup: `sudo cp -a /root/etc-ssh.bak.<DATE>/. /etc/ssh/`
5. `sudo sshd -t && sudo systemctl restart ssh`. On Ubuntu 24.04 also run `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`.

### 12.2 You cannot log in on the console either

For example: root is locked, and your user has no password or you forgot it.

1. Start the provider's rescue system. It boots a small separate system. At home, put the disk or SD card into another computer.
2. Mount the server's disk, for example at `/mnt`.
3. Fix the cause. To set a password: `chroot /mnt passwd <YOUR-USERNAME>`. To undo an SSH change, edit the files under `/mnt/etc/ssh/`.
4. Reboot into the normal system and test.

### 12.3 You lost the phone with the code generator

Use one of the emergency codes. Each works once.

If you lost those too, log in on the console and run:

```bash
mv ~/.google_authenticator ~/.google_authenticator.disabled
```

Then run `google-authenticator` again to set up a new device.

### 12.4 The firewall blocks you

On the console: `sudo ufw disable`, fix the rules, `sudo ufw enable`.

If the edge firewall blocks you, fix it in the provider's control panel. It does not depend on the server.

### 12.5 The VPN is down and SSH listens only on it

1. Log in on the console.
2. `sudo systemctl restart tailscaled`, then `tailscale status`.
3. If it asks you to sign in again, run `sudo tailscale up` and open the link. The key has probably expired (section 4.2).
4. To make SSH listen on every address again: delete `/etc/ssh/sshd_config.d/02-listen.conf`, then apply the change (section 5.3).

## 13. Differences between systems and providers

### Operating systems

| Topic | Ubuntu 24.04 | Debian 12 and 13 | Raspberry Pi OS |
|---|---|---|---|
| How SSH is started | systemd opens the port (`ssh.socket`). See section 5.3. Ubuntu 26.04 is the same. | SSH opens its own port (`ssh.service`) | Same as Debian |
| Login log | `/var/log/auth.log` | The journal only: `journalctl -t sshd -t sshd-session` | The journal only |
| UFW | Installed, turned off | Not installed: `sudo apt install ufw` | Not installed |
| Automatic updates | Installed and on | Install it (section 8.1) | Install it, and add the Raspberry Pi package source (see below) |
| AppArmor | On | On | Off by default (see below) |
| sudo for the first user | Asks for the password, except on some cloud images | Asks for the password | Asks for the password on installs from release 6.2 (April 2026). Older installs do not (section 8.7). |
| Crash reporter that resets a kernel setting (apport) | Yes (section 8.4) | No | No |
| cloud-init | On cloud images | On cloud images | Depends on the release |
| Swap | None on most cloud images | None on most cloud images | Managed by the system (`rpi-swap`). Leave it. |
| `last`, `lastb`, `lastlog` | Present | Removed in Debian 13 (section 9.2) | Removed on releases based on Debian 13 |

Whatever the system, check the result and not the config file: `sshd -T` for SSH, `ss -tulnp` for open ports, `sysctl` for kernel settings.

Raspberry Pi OS notes:

- Automatic updates. Add this line to the `Origins-Pattern` block in section 8.1, so that packages from the Raspberry Pi source are updated too: `"origin=Raspberry Pi Foundation,codename=${distro_codename},label=Raspberry Pi Foundation";`
- AppArmor. Install it with `sudo apt install apparmor apparmor-utils`. Then add `apparmor=1 security=apparmor` to the end of the single line in `/boot/firmware/cmdline.txt`, reboot, and check with `sudo aa-status`.

Newer releases bring newer OpenSSH. Ubuntu 24.04 has 9.6, Debian 13 has 10.0, and Ubuntu 26.04 has 10.2. From OpenSSH 9.8, logins are handled by a program named `sshd-session`, which matters for fail2ban (section 9.1). From 9.9, a newer key exchange is available (section 7.5). Run the verify steps after every release upgrade.

### Providers

| Provider | Edge firewall | Rescue path |
|---|---|---|
| Contabo | Contabo Firewall, in the customer panel. Blocks all incoming traffic once it is assigned to the server. | VNC console, Rescue System |
| Hetzner Cloud | Cloud Firewalls. With no rules, all incoming traffic is blocked. | Console, Rescue System |
| DigitalOcean | Cloud Firewalls. Blocks what no rule allows. | Droplet Console, Recovery Console |
| Vultr | Firewall Groups. A group with no rules does not filter anything. Add at least one rule. | Web console |
| AWS EC2 | Security Groups. A new group allows nothing in. | EC2 Serial Console, EC2 Instance Connect |
| AWS Lightsail | Instance firewall, with separate rules for IPv4 and IPv6 | Browser-based SSH |
| Oracle Cloud | Security Lists and Network Security Groups | Instance console connection |
| At home | Your router. Forward no ports. Check its IPv6 firewall. | Keyboard and screen, or the disk in another computer |

Provider features change. After you set up an edge firewall, prove it works with a test from outside (section 11). Do not rely on this table.

### A server at home

- Do not forward ports from the router. Reach the server over the private network (section 4.2).
- If a service must be public, prefer a tunnel (for example Cloudflare Tunnel or Tailscale Funnel) over a forwarded port. Your home address then stays hidden, and no port on the router is open.
- Anyone with physical access can take the disk. Do not keep secrets on a home server that you could not afford to lose with the hardware.
- The rest of the playbook applies as written.

## 14. References

- [OpenSSH manual: sshd_config](https://man.openbsd.org/sshd_config)
- [ssh-audit](https://github.com/jtesta/ssh-audit) and its [hardening guides](https://www.ssh-audit.com/hardening_guides.html)
- [Mozilla OpenSSH guidelines](https://infosec.mozilla.org/guidelines/openssh)
- [Docker: packet filtering and firewalls](https://docs.docker.com/engine/network/packet-filtering-firewalls/)
- [OWASP Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)
- [OWASP NPM Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html)
- [Tailscale documentation](https://tailscale.com/kb)
- [google-authenticator-libpam](https://github.com/google/google-authenticator-libpam)
- [fail2ban](https://github.com/fail2ban/fail2ban)
- [Lynis](https://github.com/CISOfy/lynis)
- [Let's Encrypt: integration guide](https://letsencrypt.org/docs/integration-guide/)
- [HSTS preload list: read this before you add preload](https://hstspreload.org/)
- [Cloudflare: protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks), for stricter needs
