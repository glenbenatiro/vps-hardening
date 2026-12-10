#!/usr/bin/env bash
# audit.sh - read-only security audit for a Debian, Ubuntu, or Raspberry Pi OS server.
# It makes no changes to the system.
#
# Companion to HARDENING.md. Run it, then grade the log with scripts/analyze-prompt.md.
#
# Usage:   sudo bash audit.sh [output-dir]
# Output:  one log file (mode 600) in output-dir. The default is the folder this script is in.
#          Pass - as the output-dir to print to the screen only and write no file.
#
# To audit another server without leaving a file on it:
#   ssh <SERVER> 'sudo bash -s -- -' < audit.sh > audit-of-that-server.log
#
# The log shows how the server is set up: open ports, firewall rules, who can log in,
# and where keys are stored. Treat it as private. Do not commit it or paste it anywhere public.
# It prints names, settings, and file permissions only. It never prints secret values.

set +e
TS=$(date +%Y%m%d-%H%M%S)
HOST=$(hostname)
SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
OUT_DIR="${1:-${SCRIPT_DIR:-.}}"
if [ "$OUT_DIR" = "-" ]; then OUT=""; else OUT="${OUT_DIR}/security-audit-${HOST}-${TS}.log"; fi

if [ "$(id -u)" -ne 0 ]; then
  echo "This audit needs root to see the full picture. Run it again with:  sudo bash $0"
  exit 1
fi
if [ -n "$OUT" ] && [ ! -d "$OUT_DIR" ]; then
  echo "Output folder does not exist: $OUT_DIR"
  exit 1
fi

if [ -n "$OUT" ]; then
  # Give the log to the user who ran sudo, before anything is written to it.
  # That way they can read it even if the script is stopped halfway.
  touch "$OUT" 2>/dev/null
  chmod 600 "$OUT" 2>/dev/null
  if [ -n "$SUDO_USER" ]; then chown "$SUDO_USER":"$(id -gn "$SUDO_USER" 2>/dev/null || echo "$SUDO_USER")" "$OUT" 2>/dev/null; fi
  exec > >(tee "$OUT") 2>&1
else
  exec 2>&1
fi
sec(){ printf '\n\n========== %s ==========\n' "$1"; }
have(){ command -v "$1" >/dev/null 2>&1; }

# Print login-related log lines. Ubuntu keeps them in /var/log/auth.log (rotated files are
# gzipped). Debian 12+ and Raspberry Pi OS keep them only in the journal.
authlog(){
  if ls /var/log/auth.log* >/dev/null 2>&1; then
    zcat -f /var/log/auth.log* 2>/dev/null
  else
    journalctl --no-pager -q --since "-30d" -t sshd -t sshd-session 2>/dev/null
  fi
}

# Home folders to inspect: root plus every folder in /home.
HOMES="/root $(ls -d /home/* 2>/dev/null)"

echo "SECURITY AUDIT (read-only) | host=$HOST | $(date)"
echo "Nothing is changed by this script. Log: ${OUT:-screen only, no file}"

sec "SYSTEM"
uname -a; grep -E 'PRETTY_NAME|VERSION_ID' /etc/os-release; uptime
echo "reboot-required: $( [ -f /var/run/reboot-required ] && echo YES || echo no )"
[ -f /var/run/reboot-required.pkgs ] && { echo "--- packages waiting for a reboot ---"; sort -u /var/run/reboot-required.pkgs; }
echo "running kernel: $(uname -r)"
echo "newest installed kernel: $(ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1)"
have timedatectl && timedatectl 2>/dev/null | grep -E 'Time zone|synchronized|NTP service'

sec "SSH - effective config (sshd -T)"
sshd -T 2>/dev/null | grep -iE '^(port|listenaddress|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|usepam|authenticationmethods|permitemptypasswords|allowusers|allowgroups|maxauthtries|logingracetime|clientaliveinterval|clientalivecountmax|x11forwarding|allowtcpforwarding|allowagentforwarding|gatewayports|permituserenvironment|authorizedkeysfile|persourcepenalties|ciphers|macs|kexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms) ' | sort
sec "SSH - config files in load order (sshd keeps the FIRST value it reads for each setting)"
for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
  [ -f "$f" ] || continue
  echo "# $f ($(stat -c '%a %U:%G' "$f"))"
  grep -Ev '^\s*#|^\s*$' "$f" | sed 's/^/    /'
done
sec "SSH - PAM stack (is a second factor present?)"
grep -Ev '^\s*#|^\s*$' /etc/pam.d/sshd 2>/dev/null
echo "pam_google_authenticator lines: $(grep -c pam_google_authenticator /etc/pam.d/sshd 2>/dev/null)"
sec "SSH - how it is started, and what it listens on"
echo "ssh.service / ssh.socket / sshd.service: $(for u in ssh.service ssh.socket sshd.service; do systemctl is-active "$u" 2>/dev/null; done | paste -sd' ')"
systemctl show ssh.socket -p Listen -p DropInPaths 2>/dev/null
echo "--- listeners owned by sshd or by systemd for sshd ---"
ss -tlnp 2>/dev/null | grep -E '"sshd"' || echo "(no sshd listener found; compare with the socket lines above)"
echo "--- port settings found (sshd_config and ssh.socket drop-ins) ---"
grep -rniE 'ListenStream|^\s*(Port|ListenAddress)\s' /etc/systemd/system/ssh.socket.d/ /run/systemd/generator/ssh.socket.d/ /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null
echo "--- cloud-init (it can rewrite SSH settings when it runs) ---"
if have cloud-init; then
  echo "status: $(cloud-init status 2>/dev/null | head -1); disabled marker: $( [ -f /etc/cloud/cloud-init.disabled ] && echo present || echo absent )"
  grep -rs 'ssh_pwauth' /etc/cloud/cloud.cfg /etc/cloud/cloud.cfg.d/ 2>/dev/null
else echo "(cloud-init not installed)"; fi

sec "HOST FIREWALL"
if have ufw; then ufw status verbose 2>&1; else echo "(ufw not installed)"; fi
if have nft; then echo "--- nftables tables ---"; nft list tables 2>/dev/null; fi

sec "DOCKER-USER iptables chain (the only place that filters container ports; see HARDENING.md 10.12)"
for _ipt in iptables ip6tables; do
  have "$_ipt" || { echo "($_ipt not installed)"; continue; }
  echo "--- $_ipt ---"
  $_ipt -S DOCKER-USER 2>/dev/null || { echo "(no DOCKER-USER chain)"; continue; }
  # Also print every chain that DOCKER-USER jumps to.
  for _sub in $($_ipt -S DOCKER-USER 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="-j") print $(i+1)}' | grep -vE '^(DROP|RETURN|ACCEPT|REJECT|LOG)$' | sort -u); do
    $_ipt -S "$_sub" 2>/dev/null | sed 's/^/    /'
  done
done

# UFW rules never see container traffic. Docker rewrites the destination before routing, so the
# packet goes through FORWARD, and FORWARD jumps to DOCKER-USER before any UFW chain.
# An empty DOCKER-USER while containers publish on all addresses is a real gap.
if have docker && have iptables; then
  _pub=0
  docker ps --format '{{.Ports}}' 2>/dev/null | grep -qE '0\.0\.0\.0|\[::\]' && _pub=1
  _all=$( { iptables -S DOCKER-USER 2>/dev/null
            for _sub in $(iptables -S DOCKER-USER 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="-j") print $(i+1)}' | grep -vE '^(DROP|RETURN|ACCEPT|REJECT|LOG)$' | sort -u); do iptables -S "$_sub" 2>/dev/null; done; } )
  _rules=$(echo "$_all" | grep -c '^-A')
  _drop=$(echo "$_all" | grep -cE -- '-j (DROP|REJECT)')
  if [ "$_pub" -eq 1 ] && [ "${_rules:-0}" -eq 0 ]; then
    echo "FINDING: containers publish on 0.0.0.0 or [::] but DOCKER-USER is empty."
    echo "         UFW does not cover these ports. Only an edge firewall stands in front of them."
  elif [ "$_pub" -eq 1 ] && [ "${_drop:-0}" -eq 0 ]; then
    echo "FINDING: DOCKER-USER has rules but nothing ends in DROP, so it is not a default-deny."
  else
    echo "OK: DOCKER-USER ends in a default-deny, or no container publishes on all addresses."
  fi
  # --dport sees the CONTAINER port (after the rewrite), not the published host port.
  if echo "$_all" | grep -q -- '--dport'; then
    echo "FINDING: a DOCKER-USER rule matches on --dport. That is the container port, not the published one."
    echo "         Use -m conntrack --ctorigdstport instead. See HARDENING.md 10.12."
  fi
  unset _pub _all _rules _drop
fi
# With this set to yes, a ufw reload deletes every non-builtin chain, including Docker's.
if grep -qE '^MANAGE_BUILTINS=yes' /etc/default/ufw 2>/dev/null; then
  echo "FINDING: MANAGE_BUILTINS=yes in /etc/default/ufw. A ufw reload will delete the Docker chains."
fi
unset _ipt _sub
echo "NOTE: a provider or router firewall sits outside this machine and cannot be seen from here. Check it separately."
echo "NOTE: IPv6. When no Docker network has IPv6 turned on, a port published on [::] is served by the"
echo "      docker-proxy process, goes through INPUT, and is filtered by UFW, not by DOCKER-USER."
echo "      ipv6 forwarding=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || echo '?')" \
     "ipv6 docker nat rules=$(ip6tables -t nat -S DOCKER 2>/dev/null | grep -c '^-A')"

sec "ALL LISTENING SOCKETS (0.0.0.0 and [::] mean every address; 127.0.0.1 means this machine only)"
ss -tulnp 2>/dev/null

sec "DOCKER"
if have docker; then
  echo "--- versions ---"; docker version --format 'engine {{.Server.Version}}' 2>&1
  echo "--- daemon.json ---"; cat /etc/docker/daemon.json 2>/dev/null || echo "(no /etc/docker/daemon.json; defaults in use)"
  echo "--- members of the docker group (each one is root-equivalent) ---"; getent group docker
  echo "--- containers and port bindings ---"
  docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Status}}' 2>&1
  echo "--- containers publishing on every address (each must be intended, and allowed at the edge) ---"
  docker ps --format '{{.Names}}: {{.Ports}}' 2>/dev/null | grep -E '0\.0\.0\.0|\[::\]' || echo "(none)"
  echo "--- docker daemon TCP socket (want: none) ---"; ss -tlnp 2>/dev/null | grep -E ':2375|:2376' || echo "(no docker tcp socket)"
  echo "--- risky container settings (privileged, host network, docker socket mounted, no memory limit) ---"
  for c in $(docker ps --format '{{.Names}}' 2>/dev/null); do
    docker inspect "$c" --format '{{.Name}} privileged={{.HostConfig.Privileged}} network={{.HostConfig.NetworkMode}} user="{{.Config.User}}" cap_add={{.HostConfig.CapAdd}} security_opt={{.HostConfig.SecurityOpt}} memory={{.HostConfig.Memory}}' 2>/dev/null
    docker inspect "$c" --format '{{range .Mounts}}{{println .Source}}{{end}}' 2>/dev/null | grep -E '^(/var/run/docker\.sock|/run/docker\.sock|/)$' | sed 's/^/    mounts host path: /'
  done
  echo "--- images in use and their build dates (old dates mean missed security fixes) ---"
  docker ps --format '{{.Image}}' 2>/dev/null | sort -u | while read -r i; do
    printf '%s  built=%s\n' "$i" "$(docker image inspect "$i" --format '{{.Created}}' 2>/dev/null | cut -c1-10)"
  done
  # Secret-looking environment variables. They sit in plain text in the container config, and
  # anyone who can reach the docker socket can read them. Names only. Never print values.
  echo "--- containers with secret-looking environment variables (names only) ---"
  _found=0
  for c in $(docker ps --format '{{.Names}}' 2>/dev/null); do
    keys=$(docker inspect "$c" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
           | cut -d= -f1 \
           | grep -iE '(PASS|PASSWD|PASSWORD|SECRET|TOKEN|KEY|CRED|AUTH|DSN)' | sort -u | tr '\n' ' ')
    if [ -n "$keys" ]; then echo "$c: $keys"; _found=1; fi
  done
  if [ "$_found" -eq 0 ]; then echo "(none)"; fi
  unset _found keys
else echo "(docker not installed)"; fi

sec "FAIL2BAN"
if have fail2ban-client; then
  fail2ban-client status 2>&1
  for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
    echo "--- jail: $j ---"; fail2ban-client status "$j" 2>&1 | grep -iE 'currently|total|banned|file list'
    fail2ban-client get "$j" journalmatch 2>/dev/null | tail -1 | sed 's/^/  journalmatch: /'
  done
else echo "(fail2ban not installed)"; fi

sec "AUTOMATIC UPDATES"
dpkg -l unattended-upgrades 2>/dev/null | tail -1
echo "service enabled: $(systemctl is-enabled unattended-upgrades 2>/dev/null)"
echo "--- effective settings (apt-config dump) ---"
apt-config dump 2>/dev/null | grep -E 'APT::Periodic::(Update-Package-Lists|Unattended-Upgrade) |Unattended-Upgrade::(Allowed-Origins|Origins-Pattern|Automatic-Reboot|Package-Blacklist)'
echo "--- package sources (a source that is not in the allowed list above is NOT updated automatically) ---"
ls -1 /etc/apt/sources.list.d/ 2>/dev/null
echo "packages that can be upgraded now: $(apt list --upgradable 2>/dev/null | grep -c upgradable)"
echo "held packages: $(apt-mark showhold 2>/dev/null | paste -sd' ')"
echo "--- last lines of the unattended-upgrades log ---"; tail -5 /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null
if have needrestart; then
  echo "--- services still running old versions of updated libraries (they need a restart or a reboot) ---"
  needrestart -b -r l 2>/dev/null | grep -E 'NEEDRESTART-(KCUR|KEXP|SVC)' || echo "(none)"
fi

sec "APPARMOR"
if have aa-status; then
  aa-status 2>&1 | head -6
  echo "apparmor service: $(systemctl is-active apparmor 2>/dev/null)"
  aa-status 2>/dev/null | grep -q docker-default && echo "docker-default profile: loaded" || echo "docker-default profile: not loaded (or no docker)"
else echo "(apparmor tools not installed; kernel support: $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo no))"; fi

sec "SYSCTL (values that should be set; see HARDENING.md 8.3 to 8.5)"
sysctl net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter \
  net.ipv4.conf.all.accept_source_route net.ipv6.conf.all.accept_source_route net.ipv4.conf.all.accept_redirects \
  net.ipv6.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.log_martians \
  net.ipv4.icmp_echo_ignore_broadcasts \
  fs.protected_hardlinks fs.protected_symlinks fs.protected_fifos fs.protected_regular fs.suid_dumpable \
  kernel.kptr_restrict kernel.dmesg_restrict kernel.unprivileged_bpf_disabled net.core.bpf_jit_harden \
  kernel.randomize_va_space kernel.yama.ptrace_scope 2>&1
echo "apport (it can undo fs.suid_dumpable): $(systemctl is-active apport 2>/dev/null)"

sec "ACCOUNTS - UID 0 (should be only root)"
awk -F: '$3==0{print $1" (uid 0)"}' /etc/passwd
sec "ACCOUNTS - users with a login shell"
awk -F: '$7 ~ /(bash|zsh|sh|fish)$/{print $1" -> "$7}' /etc/passwd
sec "ACCOUNTS - empty passwords (critical if any appear)"
awk -F: '($2==""){print $1" HAS EMPTY PASSWORD"}' /etc/shadow; echo "(check complete)"
sec "ACCOUNTS - password status of shell users (P = has a password, L = locked)"
for u in $(awk -F: '$7 ~ /(bash|zsh|sh|fish)$/{print $1}' /etc/passwd); do passwd -S "$u" 2>/dev/null; done
sec "ACCOUNTS - powerful groups"
getent group sudo wheel adm docker lxd 2>/dev/null

sec "SUDOERS (look for NOPASSWD and for wide grants)"
grep -E '^Defaults' /etc/sudoers 2>/dev/null
echo "--- /etc/sudoers.d/* ---"
for f in /etc/sudoers.d/*; do [ -f "$f" ] && { echo "# $f"; grep -Ev '^\s*#|^\s*$' "$f"; }; done
echo "--- NOPASSWD grants (review each one) ---"; grep -rIE 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || echo "(none)"

sec "SSH authorized_keys (who can log in; fingerprints and comments only)"
for h in $HOMES; do
  for ak in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
    [ -s "$ak" ] || continue
    echo "# $ak ($(stat -c '%a %U:%G' "$ak"))"
    ssh-keygen -lf "$ak" 2>&1 | sed 's/^/  /'
    # Options written in front of a key limit it, for example from="address" or restrict.
    # Print the options and the comment only, never the key.
    awk '!/^[[:space:]]*(#|$)/ { o=""; for (i=1; i<=NF; i++) { if ($i ~ /^(ssh-|ecdsa-|sk-)/) break; o = o " " $i }
         print "  limits:" (o == "" ? " none" : o) "  (" $NF ")" }' "$ak"
  done
done
sec "SSH private keys on this server (a key with no passphrase lets an intruder move on to other machines)"
for h in $HOMES; do
  for k in "$h"/.ssh/*; do
    [ -f "$k" ] || continue
    grep -qiE 'PRIVATE KEY' "$k" 2>/dev/null || continue
    if ssh-keygen -y -P '' -f "$k" >/dev/null 2>&1; then echo "  NO PASSPHRASE: $k"; else echo "  passphrase:    $k"; fi
  done
done
sec "SSH outbound reach (what this server's keys can log in to)"
for h in $HOMES; do cfg="$h/.ssh/config"; [ -f "$cfg" ] && { echo "# $cfg"; grep -iE '^\s*(Host|User|IdentityFile|ProxyJump|ControlMaster|ControlPersist|ForwardAgent) ' "$cfg"; }; done
echo "--- open SSH master sockets (a live one lets new sessions skip login, including the second factor) ---"
find $HOMES -maxdepth 2 -type s -path '*/.ssh/*' 2>/dev/null || true

sec "STORED CREDENTIALS (which login files exist; permissions only, never contents)"
for h in $HOMES; do
  for p in .git-credentials .netrc .npmrc .pypirc .docker/config.json .aws/credentials .config/gcloud .kube/config .config/gh/hosts.yml .config/rclone/rclone.conf; do
    [ -e "$h/$p" ] && stat -c '%a %U:%G %n' "$h/$p"
  done
done
echo "(each file listed is something an intruder on that account could use; keep the list short and the tokens narrow)"

sec "SECRETS AT REST - .env and key files that group or others can read (permissions only)"
find /home /srv /root /opt -maxdepth 5 \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -name 'acme.json' -o -name 'credentials*.json' -o -name 'service-account*.json' \) ! -name '*.example' ! -name '*.sample' -type f -not -path '*/node_modules/*' -perm /044 -exec stat -c '%a %U:%G %n' {} \; 2>/dev/null | head -40
echo "(only files that group or others can read are listed; an empty list is good)"

sec "FORGOTTEN SERVICES"
echo "--- remote desktop, file sharing, and legacy login packages (want: empty) ---"
dpkg -l 2>/dev/null | grep -Ei 'nomachine|xrdp|x11vnc|tigervnc|vino|anydesk|teamviewer|rustdesk|telnetd|vsftpd|proftpd' || echo "(none)"
echo "--- avahi/mDNS ---"; systemctl is-active avahi-daemon 2>/dev/null
echo "--- users with lingering turned on (their user services keep running after logout) ---"
ls -1 /var/lib/systemd/linger/ 2>/dev/null || true
loginctl list-users 2>/dev/null
echo "--- failed units ---"; systemctl --failed --no-legend 2>/dev/null | head -20

sec "TAILSCALE (if installed)"
if have tailscale; then
  tailscale status 2>&1 | head -20
  echo "tailscaled enabled at boot: $(systemctl is-enabled tailscaled 2>/dev/null)"
  echo "key expiry of this device: $(tailscale status --peers=false --json 2>/dev/null | grep -m1 -i '"KeyExpiry"' || echo 'not set (expiry is disabled)')"
  echo "serve: $(tailscale serve status 2>&1 | head -3 | paste -sd'|')"
  echo "funnel (public exposure; want: none): $(tailscale funnel status 2>&1 | head -3 | paste -sd'|')"
else echo "(tailscale not installed)"; fi

sec "SIGNS OF COMPROMISE - recent logins"
if have last; then last -a -n 20 2>/dev/null | head -22; else echo "(last not installed; on newer systems try: wtmpdb last)"; fi
echo "--- accounts that have ever logged in ---"
if have lastlog; then lastlog 2>/dev/null | grep -vi 'Never logged in'; elif have lastlog2; then lastlog2 2>/dev/null; fi
sec "SIGNS OF COMPROMISE - successful SSH logins by source address"
authlog | grep -E 'Accepted ' | grep -oE 'from [0-9a-fA-F.:]+' | sort | uniq -c | sort -rn | head -20
echo "--- by login method ---"
authlog | grep -oE 'Accepted [a-z/-]+' | sort | uniq -c | sort -rn
sec "SIGNS OF COMPROMISE - failed login volume"
echo "failed or invalid-user lines: $(authlog | grep -cE 'Failed password|Invalid user')"
authlog | grep -E 'Failed password|Invalid user' | grep -oE 'from [0-9a-fA-F.:]+' | sort | uniq -c | sort -rn | head -10
sec "SIGNS OF COMPROMISE - cron and timers"
echo "--- per-user crontabs ---"; for u in $(cut -d: -f1 /etc/passwd); do c=$(crontab -l -u "$u" 2>/dev/null | grep -Ev '^\s*#|^\s*$'); [ -n "$c" ] && printf '[%s]\n%s\n' "$u" "$c"; done; echo "(end crontabs)"
echo "--- /etc/cron.d ---"; ls -la /etc/cron.d 2>/dev/null
echo "--- /etc/crontab (non-comment) ---"; grep -vhE '^\s*#|^\s*$' /etc/crontab 2>/dev/null
echo "--- timers ---"; systemctl list-timers --all --no-pager 2>/dev/null | head -30
echo "--- unit files added or changed in the last 30 days ---"; find /etc/systemd/system /lib/systemd/system -name '*.service' -mtime -30 2>/dev/null
sec "SIGNS OF COMPROMISE - processes running from temporary folders"
ls -l /proc/*/exe 2>/dev/null | grep -E ' /tmp/| /dev/shm/| /var/tmp/' || echo "(none)"

sec "HOST INTEGRITY TOOLS (information only)"
for t in rkhunter chkrootkit aide auditd debsums lynis; do have "$t" && echo "  $t: installed" || echo "  $t: not installed"; done

# The SUID scan runs last because it is the slowest part. Everything else is already in the log.
# System folders are scanned first and in full. The rest of the disk gets a time limit, because
# a large data disk can take many minutes to walk.
sec "SUID BINARIES"
echo "--- system folders ---"
find /usr /bin /sbin /opt /etc -xdev -perm -4000 -type f 2>/dev/null | sort -u
echo "--- everywhere else (image folders and caches skipped; stops after 90 seconds; want: none) ---"
timeout 90 find / -xdev \( -path /usr -o -path /bin -o -path /sbin -o -path /opt -o -path /etc -o -path /proc -o -path /sys -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /snap -o -path /var/lib/snapd -o -name node_modules -o -name .cache -o -name .vscode-server -o -name .git -o -name .nvm \) -prune -o -perm -4000 -type f -print 2>/dev/null | sort
if [ "${PIPESTATUS[0]}" -eq 124 ]; then
  echo "NOTE: the scan reached its 90 second limit before it covered the whole disk."
else
  echo "(scan complete)"
fi

sec "DONE"
echo "Read-only audit complete. No changes were made to this system."
echo "Log written to: ${OUT:-screen only, no file}"
echo "Next: grade the log against HARDENING.md, or give it to Claude Code with scripts/analyze-prompt.md."
