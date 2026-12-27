#!/usr/bin/env bash
# =============================================================================
# uninstall.sh — removes everything install.sh added, for a clean retry
#
# Reverses install.sh's changes: stops any running hashcat-panel jobs, removes
# the Apache/nginx vhost it created (both variants are checked — whichever
# exists is removed), the self-signed cert/key it generated, the "Listen"
# line it added to Apache's ports.conf, and the deployed application
# directory itself.
#
# What this does NOT do, deliberately:
#   - Uninstall PHP, Apache, or nginx themselves. install.sh only installed
#     these as generic system packages it found missing; removing them could
#     affect other things on this machine that also depend on them, and
#     install.sh is idempotent against them already being present, so there's
#     no need to remove them just to "try the install again."
#   - Remove the web server user from the GPU device group it was added to,
#     for the same reason — it may be relied on by something else. The exact
#     command to undo this, if you want it, is printed at the end.
#
# Usage:
#   sudo ./uninstall.sh [options]
#
# Options:
#   --install-dir PATH   Must match what was used with install.sh.
#                         Default: /var/www/hashcat-panel
#   --purge-data          Delete data/ (database, uploaded hashes, cracked
#                          results, encryption key copy) immediately, with
#                          no backup. Default: back it up instead (see below).
#   --keep-data            Leave the ENTIRE install directory untouched —
#                          only remove the web server config and cert/key.
#   --remove-nvidia        Also purge the NVIDIA driver and any CUDA toolkit
#                          install.sh/fix-cuda-toolkit-mismatch.sh installed.
#                          Default: left alone (see below for why).
#   --yes, -y              Skip the confirmation prompt.
#   -h, --help              Show this help.
#
# --remove-nvidia is opt-in, not default, because the GPU driver is a much
# bigger, more disruptive thing to remove than this panel's own files —
# something else on the machine may depend on it, and removing a working
# driver is far more likely to leave a system in a worse state than skipping
# it. It also does NOT revert enabling contrib/non-free(-firmware) in your
# package sources, since other software you've installed since may now
# depend on that too — it only reports that this was left in place.
#
# Default data/ handling (neither --purge-data nor --keep-data given):
#   data/ is moved to /root/hashcat-panel-data-backup-<timestamp>/ before the
#   rest of the install directory is removed — so cracked results aren't
#   silently destroyed just because you're reinstalling.
# =============================================================================

set -Eeuo pipefail

INSTALL_DIR="/var/www/hashcat-panel"
DATA_MODE="backup"   # backup | purge | keep
REMOVE_NVIDIA=0
ASSUME_YES=0
LOG_FILE="/var/log/hashcat-panel-uninstall.log"

c_red=$'\e[31m'; c_grn=$'\e[32m'; c_ylw=$'\e[33m'; c_blu=$'\e[34m'; c_off=$'\e[0m'
log()  { printf '%s[%(%F %T)T] %s%s\n' "$c_blu" -1 "$*" "$c_off" | tee -a "$LOG_FILE"; }
ok()   { printf '%s[ OK ] %s%s\n'  "$c_grn" "$*" "$c_off" | tee -a "$LOG_FILE"; }
warn() { printf '%s[WARN] %s%s\n'  "$c_ylw" "$*" "$c_off" | tee -a "$LOG_FILE"; }
die()  { printf '%s[FAIL] %s%s\n'  "$c_red" "$*" "$c_off" | tee -a "$LOG_FILE" >&2; exit 1; }
trap 'die "Error on line $LINENO (exit code $?). See $LOG_FILE"' ERR

usage() { sed -n '2,33p' "$0"; exit 0; }

while [[ $# -gt 0 ]]; do
  case $1 in
    --install-dir) INSTALL_DIR="${2:?}"; shift ;;
    --purge-data)  DATA_MODE="purge" ;;
    --keep-data)   DATA_MODE="keep" ;;
    --remove-nvidia) REMOVE_NVIDIA=1 ;;
    --yes|-y)      ASSUME_YES=1 ;;
    -h|--help)     usage ;;
    *) die "Unknown option: $1 (see --help)" ;;
  esac
  shift
done

[[ $EUID -eq 0 ]] || die "Run as root: sudo $0 $*"
: > "$LOG_FILE"

CERT_PATH="/etc/ssl/certs/hashcat-panel.crt"
KEY_PATH="/etc/ssl/private/hashcat-panel.key"

FAMILY=""
detect_distro() {
  # 'return 0', not bare 'return' — see the note on the same pattern in
  # remove_nvidia() below; this one is just as capable of misattributing a
  # spurious failure to whatever runs right after detect_distro() returns.
  [[ -r /etc/os-release ]] || return 0
  . /etc/os-release
  local all=" ${ID:-} ${ID_LIKE:-} "
  if   [[ $all == *" debian "* || $all == *" ubuntu "* ]]; then FAMILY="apt"
  elif [[ $all == *" fedora "* || $all == *" rhel "* || $all == *" centos "* ]]; then FAMILY="dnf"
  elif [[ $all == *" arch "* ]]; then FAMILY="pacman"
  elif [[ $all == *" suse "* ]]; then FAMILY="zypper"
  fi
}
detect_distro

echo "This will remove:"
echo "  - Any running hashcat-panel jobs (SIGTERM to each)"
echo "  - The Apache/nginx vhost named hashcat-panel.conf, wherever found"
echo "  - The self-signed cert/key at $CERT_PATH / $KEY_PATH"
echo "  - The 'Listen' line this installer added to Apache's ports.conf"
case $DATA_MODE in
  backup) echo "  - ${INSTALL_DIR} (data/ backed up first to /root/hashcat-panel-data-backup-<timestamp>/)" ;;
  purge)  echo "  - ${INSTALL_DIR} ENTIRELY, including data/ — NO backup (--purge-data)" ;;
  keep)   echo "  - Nothing under ${INSTALL_DIR} — only web server config/cert (--keep-data)" ;;
esac
if [[ $REMOVE_NVIDIA -eq 1 ]]; then
  echo "  - The NVIDIA driver and any /usr/local/cuda-* toolkit (--remove-nvidia)"
else
  echo "  - NVIDIA driver/CUDA toolkit: left alone (pass --remove-nvidia to also remove them)"
fi
echo
echo "NOT removed: PHP, Apache/nginx packages themselves, or GPU group membership."
echo
if [[ $ASSUME_YES -ne 1 ]]; then
  read -r -p "Continue? (yes/no): " ans
  [[ $ans == "yes" ]] || die "Aborted by user."
fi

# ------------------------------- stop running jobs ----------------------------
stop_panel_jobs() {
  log "Looking for running hashcat-panel jobs..."
  local found=0
  # grep/awk finding nothing (the normal case — no jobs running) exits
  # non-zero, which under 'set -o pipefail' makes the whole pipeline report
  # failure even though "no jobs found" isn't an error. Writing to a temp
  # file first (rather than a `< <(...)` process substitution) also avoids
  # a separate quirk: a trap firing inside that subshell only kills the
  # subshell, not this script, which was producing a confusing spurious
  # "[FAIL]" right next to the correct "no jobs found" message.
  local tmp; tmp=$(mktemp)
  ps -eo pid,args | grep -- '--session panel_job_' | grep -v grep | awk '{pid=$1; $1=""; print pid, $0}' > "$tmp" || true
  while read -r pid cmd; do
    [[ -z $pid ]] && continue
    found=1
    warn "Stopping job process (pid $pid): $cmd"
    kill -TERM "$pid" 2>/dev/null || true
  done < "$tmp"
  rm -f "$tmp"
  if [[ $found -eq 1 ]]; then sleep 1; ok "Sent SIGTERM to running job(s)."; else ok "No running jobs found."; fi
}

# ------------------------------- web server config ----------------------------
remove_vhosts() {
  log "Removing web server configuration..."
  local removed=0
  local apache_paths=(
    /etc/apache2/sites-available/hashcat-panel.conf
    /etc/apache2/sites-enabled/hashcat-panel.conf
    /etc/httpd/conf.d/hashcat-panel.conf
  )
  local nginx_paths=(
    /etc/nginx/sites-available/hashcat-panel.conf
    /etc/nginx/sites-enabled/hashcat-panel.conf
    /etc/nginx/conf.d/hashcat-panel.conf
  )
  for p in "${apache_paths[@]}" "${nginx_paths[@]}"; do
    if [[ -e $p || -L $p ]]; then
      rm -f "$p"
      ok "Removed $p"
      removed=1
    fi
  done
  [[ $removed -eq 0 ]] && warn "No hashcat-panel vhost files found (already removed, or a non-default path was used)."

  if [[ -f /etc/apache2/ports.conf ]] && grep -q 'added by hashcat-panel installer' /etc/apache2/ports.conf; then
    # The marker is its own comment line immediately followed by the Listen
    # line it was written to tag (see install.sh) — remove both together.
    sed -i '/added by hashcat-panel installer/{N;d}' /etc/apache2/ports.conf
    ok "Removed the Listen line this installer added to ports.conf."
  fi
}

remove_cert() {
  log "Removing the self-signed certificate..."
  local removed=0
  [[ -f $CERT_PATH ]] && { rm -f "$CERT_PATH"; removed=1; }
  [[ -f $KEY_PATH  ]] && { rm -f "$KEY_PATH";  removed=1; }
  [[ $removed -eq 1 ]] && ok "Certificate/key removed." || warn "No hashcat-panel cert/key found at the expected paths."
}

reload_webservers() {
  log "Reloading web servers (only those installed/active will actually restart)..."
  for svc in apache2 httpd nginx php-fpm php8.1-fpm php8.3-fpm; do
    # An explicit 'if' condition is always exempt from errexit, unlike the
    # left side of a '&&' chain in some bash versions/contexts — a
    # not-installed service (the normal case for most of this list) must
    # not be treated as this script's own error.
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
      systemctl reload "$svc" 2>/dev/null || systemctl restart "$svc" 2>/dev/null || true
    fi
  done
  ok "Reload attempted for any active web/PHP services."
}

# ------------------------------- NVIDIA removal --------------------------------
remove_nvidia() {
  # 'return 0', not a bare 'return': a bare return passes on the exit status
  # of the failed test on its left — which is exactly the bug that caused
  # every "[FAIL] Error on line ..." in earlier runs, misattributed to
  # whatever function was called immediately before this one in main().
  [[ $REMOVE_NVIDIA -eq 1 ]] || return 0
  log "Removing NVIDIA driver and any CUDA toolkit (--remove-nvidia)..."

  for cuda_dir in /usr/local/cuda-*; do
    [[ -d $cuda_dir ]] && { rm -rf "$cuda_dir"; ok "Removed $cuda_dir"; }
  done
  rm -f /etc/ld.so.conf.d/cuda.conf /etc/profile.d/cuda.sh
  ldconfig 2>/dev/null || true

  case $FAMILY in
    apt)
      DEBIAN_FRONTEND=noninteractive apt-get purge -y 'nvidia-driver*' 'nvidia-kernel-*' firmware-misc-nonfree 2>/dev/null || true
      DEBIAN_FRONTEND=noninteractive apt-get autoremove --purge -y 2>/dev/null || true
      ;;
    dnf)
      dnf -y remove akmod-nvidia 'xorg-x11-drv-nvidia*' 2>/dev/null || true
      ;;
    pacman)
      pacman -Rns --noconfirm nvidia nvidia-utils nvidia-settings 2>/dev/null || true
      ;;
    zypper)
      zypper --non-interactive remove x11-video-nvidiaG06 2>/dev/null || true
      ;;
    *)
      warn "Unrecognized distro family — remove the NVIDIA driver package manually." ;;
  esac
  ok "NVIDIA driver/CUDA removal attempted (see above for what your package manager actually did)."
  warn "contrib/non-free(-firmware) in your package sources was NOT reverted — other software"
  warn "may depend on it now; remove it by hand if you're sure nothing else needs it."
}

# ------------------------------- data + files ---------------------------------
remove_install_dir() {
  if [[ ! -d $INSTALL_DIR ]]; then
    warn "${INSTALL_DIR} doesn't exist — nothing to remove there."
    return
  fi

  case $DATA_MODE in
    keep)
      warn "Leaving ${INSTALL_DIR} untouched (--keep-data). Only web server config/cert were removed above."
      ;;
    purge)
      log "Deleting ${INSTALL_DIR} entirely, including data/ (--purge-data, no backup)..."
      rm -rf "$INSTALL_DIR"
      ok "${INSTALL_DIR} removed."
      ;;
    backup)
      if [[ -d "${INSTALL_DIR}/data" ]]; then
        local backup_dir="/root/hashcat-panel-data-backup-$(date +%Y%m%d-%H%M%S)"
        log "Backing up ${INSTALL_DIR}/data to ${backup_dir} before removing the install directory..."
        mv "${INSTALL_DIR}/data" "$backup_dir"
        ok "Data backed up to: $backup_dir"
      fi
      log "Removing ${INSTALL_DIR} (data/ already backed up out of it)..."
      rm -rf "$INSTALL_DIR"
      ok "${INSTALL_DIR} removed."
      ;;
  esac
}

print_summary() {
  echo
  ok "Uninstall complete."
  echo "  Log: ${LOG_FILE}"
  echo
  case $DATA_MODE in
    backup) warn "Your data/ directory (database, hashes, cracked results, key copy) was moved, not deleted — see the path logged above." ;;
    purge)  warn "data/ was permanently deleted, as requested with --purge-data." ;;
    keep)   warn "${INSTALL_DIR} was left in place, as requested with --keep-data." ;;
  esac
  echo
  warn "Not removed (by design — see the top of this script for why):"
  warn "  - PHP, Apache, and/or nginx packages themselves"
  warn "  - The web server user's membership in the GPU device group (e.g. 'video')."
  warn "    To undo that too, if you want: sudo gpasswd -d www-data video"
  warn "    (adjust the username/group to whatever install.sh reported for your system)"
  echo
  ok "You can now run install.sh again for a clean install."
}

# ================================== main =======================================
stop_panel_jobs
remove_vhosts
remove_cert
reload_webservers
remove_nvidia
remove_install_dir
print_summary
