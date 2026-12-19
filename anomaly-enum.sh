#!/usr/bin/env bash
#
# anomaly-enum.sh  --  high-signal Linux privesc enumeration for CTF / OSCP
#
# Philosophy: don't match known-bad signatures (LinPEAS already does that).
# Instead surface what is *out of place* relative to a stock install of this
# distro, using the package database as a ground-truth baseline. On a CTF or
# OSCP box, the thing that doesn't belong is almost always the intended path.
#
# Safe + read-only. No network required. No files written to the target.
# Usage:  bash anomaly-enum.sh            (run on the target as your low-priv user)
#         bash anomaly-enum.sh | tee loot.txt
#
# Legal: only run against systems you are authorised to test (HTB/PG labs,
# your own VMs, or an engagement with written permission).

export LC_ALL=C
RED=$'\e[31m'; YEL=$'\e[33m'; GRN=$'\e[32m'; CYN=$'\e[36m'; BOLD=$'\e[1m'; RST=$'\e[0m'
# Disable colour if not a terminal
if [ ! -t 1 ]; then RED=; YEL=; GRN=; CYN=; BOLD=; RST=; fi

hdr()  { printf '\n%s==== %s ====%s\n' "$CYN$BOLD" "$1" "$RST"; }
flag() { printf '%s[!]%s %s\n' "$RED$BOLD" "$RST" "$1"; }   # investigate this
note() { printf '%s[*]%s %s\n' "$YEL" "$RST" "$1"; }        # context
ok()   { printf '%s[+]%s %s\n'  "$GRN" "$RST" "$1"; }       # informational

# ---------------------------------------------------------------------------
# Detect package manager once; defines owner() and verify()
# ---------------------------------------------------------------------------
PKG=none
if command -v dpkg >/dev/null 2>&1; then PKG=dpkg
elif command -v rpm >/dev/null 2>&1; then PKG=rpm; fi

# owner <path> -> prints owning package, or nothing if UNOWNED (custom file)
owner() {
  case "$PKG" in
    dpkg) dpkg -S "$1" 2>/dev/null | head -n1 ;;
    rpm)  rpm -qf "$1" 2>/dev/null | grep -v 'not owned' ;;
    *)    echo "?" ;;   # unknown: can't decide, treat as inconclusive
  esac
}

# is_unowned <path> -> return 0 (true) only if the pkg DB is sure it's unowned
is_unowned() {
  [ "$PKG" = none ] && return 1
  local o; o=$(owner "$1")
  [ -z "$o" ]
}

# ---------------------------------------------------------------------------
hdr "WHO AM I  (orient)"
id 2>/dev/null
note "Groups to get excited about: docker, lxd, lxc, disk, adm, sudo, wheel, shadow"
for g in docker lxd lxc disk adm shadow; do
  if id -nG 2>/dev/null | tr ' ' '\n' | grep -qx "$g"; then
    flag "You are in the '$g' group -- frequently root-equivalent on its own."
  fi
done

# ---------------------------------------------------------------------------
hdr "SUDO RIGHTS  (check GTFOBins for each entry)"
if command -v sudo >/dev/null 2>&1; then
  SUDO_OUT=$(sudo -n -l 2>/dev/null)
  if [ -n "$SUDO_OUT" ]; then
    printf '%s\n' "$SUDO_OUT"
    echo "$SUDO_OUT" | grep -q 'NOPASSWD' && flag "NOPASSWD entries present -- no password needed."
    echo "$SUDO_OUT" | grep -Eq 'env_keep.*LD_PRELOAD|env_keep.*LD_LIBRARY' && \
      flag "LD_PRELOAD/LD_LIBRARY_PATH preserved via env_keep -- shared-library injection."
    echo "$SUDO_OUT" | grep -q '(ALL.*: ALL.*) ALL' && flag "Full sudo (ALL) -- straight to root."
  else
    note "sudo -l needs a password or returned nothing (try again if you have the password)."
  fi
else
  note "sudo not installed."
fi

# ---------------------------------------------------------------------------
hdr "CUSTOM / UNOWNED SUID & SGID BINARIES  (the money check)"
note "A default SUID binary belongs to a package. One that doesn't was placed here."
STD_ALLOW='^/(usr/)?s?bin/(passwd|chfn|chsh|newgrp|gpasswd|sudo|su|mount|umount|fusermount[0-9]*|ping|ping6|pkexec|at|crontab|wall|write|expiry|ssh-agent)$'
found_suid=0
while IFS= read -r f; do
  [ -z "$f" ] && continue
  found_suid=1
  if is_unowned "$f"; then
    flag "UNOWNED SUID (custom binary): $f"
  elif echo "$f" | grep -Eqv '^/(usr/)?s?bin/|^/usr/lib' ; then
    flag "SUID in non-standard location: $f"
  elif echo "$f" | grep -Eq "$STD_ALLOW"; then
    ok  "stock: $f"
  else
    note "SUID worth checking vs GTFOBins: $f"
  fi
done < <(find / -perm -4000 -type f 2>/dev/null)
[ "$found_suid" = 0 ] && note "No SUID binaries found (unusual)."

echo
note "SGID binaries (same logic, SGID is rarer as a direct vector):"
find / -perm -2000 -type f 2>/dev/null | while IFS= read -r f; do
  if is_unowned "$f"; then flag "UNOWNED SGID (custom): $f"
  else echo "    $f"; fi
done

# ---------------------------------------------------------------------------
hdr "FILE CAPABILITIES"
if command -v getcap >/dev/null 2>&1; then
  CAPS=$(getcap -r / 2>/dev/null)
  if [ -n "$CAPS" ]; then
    printf '%s\n' "$CAPS"
    echo "$CAPS" | grep -Eiq 'cap_setuid|cap_setgid'      && flag "cap_setuid/setgid -> set own UID to 0 (e.g. python/perl = instant root)."
    echo "$CAPS" | grep -Eiq 'cap_dac_read_search'        && flag "cap_dac_read_search -> read any file (/etc/shadow)."
    echo "$CAPS" | grep -Eiq 'cap_dac_override'           && flag "cap_dac_override -> write any file (/etc/passwd)."
    echo "$CAPS" | grep -Eiq 'cap_sys_admin|cap_sys_ptrace' && flag "cap_sys_admin/ptrace -> broad, usually root."
  else
    note "No file capabilities set."
  fi
else
  note "getcap not available."
fi

# ---------------------------------------------------------------------------
hdr "MODIFIED PACKAGE FILES  (tampered configs / binaries vs stock install)"
note "'5' in the flags column = file contents differ from what the package shipped."
case "$PKG" in
  dpkg)
    # dpkg -V: columns like '??5??????' ; 'c' lines are config files (often expected)
    dpkg -V 2>/dev/null | awk '$1 ~ /5/ {print}' | while IFS= read -r line; do
      path=$(echo "$line" | awk '{print $NF}')
      if echo "$path" | grep -Eq '^/etc/(sudoers|passwd|shadow|crontab)|cron|/usr/bin|/bin|/sbin'; then
        flag "modified: $line"
      else
        note "modified: $line"
      fi
    done
    ;;
  rpm)
    rpm -Va 2>/dev/null | awk '$1 ~ /5/ {print}' | while IFS= read -r line; do
      flag "modified: $line"
    done
    ;;
  *)
    note "No dpkg/rpm -- can't baseline-verify. Fall back to LinPEAS + manual checks."
    ;;
esac

# ---------------------------------------------------------------------------
hdr "WRITABLE FILES IN SENSITIVE PLACES  (write = control)"
note "Anything you can write here is a likely root chain (cron payload, PATH hijack, passwd)."
# Sensitive individual files
for f in /etc/passwd /etc/shadow /etc/sudoers; do
  [ -w "$f" ] && flag "WRITABLE: $f  -> direct account/root manipulation"
done
# Writable dirs/files in high-value trees
for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly \
         /etc/sudoers.d /etc/init.d /etc/systemd/system /usr/local/bin /usr/local/sbin; do
  [ -d "$d" ] || continue
  find "$d" -writable 2>/dev/null | while IFS= read -r w; do
    flag "WRITABLE in $d: $w"
  done
done
# Writable directories that sit on root's PATH (classic PATH hijack target)
note "Writable dirs on a privileged PATH enable PATH hijacking:"
for p in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
  [ -w "$p" ] && flag "WRITABLE PATH dir: $p"
done

# ---------------------------------------------------------------------------
hdr "CRON  (static view -- also run pspy for time-based jobs you can't see)"
for c in /etc/crontab /etc/cron.d/*; do
  [ -f "$c" ] || continue
  printf '%s--- %s ---%s\n' "$BOLD" "$c" "$RST"
  cat "$c" 2>/dev/null
done
note "Scripts referenced by root cron that are writable by you = instant root:"
# Pull script paths out of crontab files and test writability
grep -rhoE '/[^[:space:]]+\.(sh|py|pl)' /etc/crontab /etc/cron.d/ 2>/dev/null | sort -u | while IFS= read -r s; do
  [ -e "$s" ] || continue
  if [ -w "$s" ]; then flag "WRITABLE cron script: $s"
  else note "cron script (not writable): $s"; fi
  # also flag if its directory is writable (wildcard / replace tricks)
  sd=$(dirname "$s")
  [ -w "$sd" ] && flag "WRITABLE dir holding cron script: $sd"
done
command -v pspy >/dev/null 2>&1 && note "pspy is present -- run it to catch hidden/time-based jobs." \
  || note "pspy not on target: upload it to catch cron jobs that aren't in crontab files."

# ---------------------------------------------------------------------------
hdr "STRAY CREDENTIALS & SSH KEYS"
note "Private keys / creds left on disk are reused far more often than they should be."
find / \( -name 'id_rsa' -o -name 'id_ed25519' -o -name 'id_ecdsa' -o -name 'id_dsa' \) -readable 2>/dev/null \
  | while IFS= read -r k; do flag "readable private key: $k"; done
# Writable authorized_keys = add your own key
for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -w "$ak" ] 2>/dev/null && flag "WRITABLE authorized_keys: $ak  -> append your pubkey"
done
note "Also grep configs/history manually: ~/.bash_history, *.conf, *.php, .git, backups."

# ---------------------------------------------------------------------------
hdr "KERNEL & DISTRO  (last-resort kernel-exploit check)"
uname -a 2>/dev/null
[ -r /etc/os-release ] && grep -E 'PRETTY_NAME' /etc/os-release
note "Only reach for kernel exploits after config vectors are exhausted (instability risk)."

# ---------------------------------------------------------------------------
hdr "SUMMARY"
note "Prioritise every ${RED}[!]${RST}${YEL} line above, roughly in this order:"
cat <<'EOF'
    1. sudo rights / your group memberships      (cheapest, safest)
    2. UNOWNED or oddly-placed SUID binaries      (the custom-binary path)
    3. Dangerous capabilities
    4. Writable sensitive files / cron scripts    (write = control)
    5. Modified package files (tampered configs)
    6. Stray credentials / SSH keys
    7. Kernel exploit                             (only if nothing else works)
EOF
note "This tool surfaces candidates. Confirm each against GTFOBins/HackTricks before firing."
