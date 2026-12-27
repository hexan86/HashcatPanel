#!/usr/bin/env bash
# =============================================================================
# install.sh — automated deployment for hashcat-panel
#
# Automates every step in the Installation Guide: PHP + extensions, a web
# server (Apache or nginx), file deployment and permissions, GPU device
# group access, the libsodium encryption key, a self-signed HTTPS cert, and
# the first admin account.
#
# Run this FROM INSIDE the unzipped hashcat-panel directory:
#   cd hashcat-panel
#   sudo ./install.sh
#
# What it does NOT do for you:
#   - Install or fix the NVIDIA driver / hashcat itself. Confirm
#     `hashcat -b -m 0` already works before running this.
#   - Set up a real (non-self-signed) TLS certificate for production/public
#     use — bring your own if this isn't staying on a private LAN.
#
# Usage:
#   sudo ./install.sh [options]
#
# Options:
#   --webserver apache|nginx     Default: apache
#   --install-dir PATH           Default: /var/www/hashcat-panel
#   --servername NAME            Default: hashcat-panel.local
#   --https-port PORT            Default: 8443
#   --http                       Serve plain HTTP instead of HTTPS (no cert,
#                                 no encryption in transit). Only use this on
#                                 a trusted localhost/LAN — see the warning
#                                 this flag prints. Default: off (HTTPS)
#   --http-port PORT             Port to use with --http. Default: 8080
#   --allow-cidr "a,b,c"         Comma-separated IPs/CIDRs allowed in,
#                                 in addition to 127.0.0.1/::1. Default: none
#   --admin-user NAME            Create the first admin non-interactively
#   --admin-pass PASS            (both required together; omit both to be
#                                 prompted interactively at the end instead)
#   --yes, -y                    Skip the confirmation prompt
#   -h, --help                   Show this help
# =============================================================================

set -Eeuo pipefail

WEBSERVER="apache"
INSTALL_DIR="/var/www/hashcat-panel"
SERVERNAME="hashcat-panel.local"
HTTPS_PORT="8443"
USE_HTTPS=1
HTTP_PORT="8080"
ALLOW_CIDR=""
ADMIN_USER=""
ADMIN_PASS=""
ASSUME_YES=0
LOG_FILE="/var/log/hashcat-panel-install.log"

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

c_red=$'\e[31m'; c_grn=$'\e[32m'; c_ylw=$'\e[33m'; c_blu=$'\e[34m'; c_off=$'\e[0m'
log()  { printf '%s[%(%F %T)T] %s%s\n' "$c_blu" -1 "$*" "$c_off" | tee -a "$LOG_FILE"; }
ok()   { printf '%s[ OK ] %s%s\n'  "$c_grn" "$*" "$c_off" | tee -a "$LOG_FILE"; }
warn() { printf '%s[WARN] %s%s\n'  "$c_ylw" "$*" "$c_off" | tee -a "$LOG_FILE"; }
die()  { printf '%s[FAIL] %s%s\n'  "$c_red" "$*" "$c_off" | tee -a "$LOG_FILE" >&2; exit 1; }
trap 'die "Error on line $LINENO (exit code $?). See $LOG_FILE"' ERR

have() { command -v "$1" >/dev/null 2>&1; }
usage() { sed -n '2,40p' "$0"; exit 0; }

while [[ $# -gt 0 ]]; do
  case $1 in
    --webserver)   WEBSERVER="${2:?}"; shift ;;
    --install-dir) INSTALL_DIR="${2:?}"; shift ;;
    --servername)  SERVERNAME="${2:?}"; shift ;;
    --https-port)  HTTPS_PORT="${2:?}"; shift ;;
    --http)        USE_HTTPS=0 ;;
    --http-port)   HTTP_PORT="${2:?}"; shift ;;
    --allow-cidr)  ALLOW_CIDR="${2:?}"; shift ;;
    --admin-user)  ADMIN_USER="${2:?}"; shift ;;
    --admin-pass)  ADMIN_PASS="${2:?}"; shift ;;
    --yes|-y)      ASSUME_YES=1 ;;
    -h|--help)     usage ;;
    *) die "Unknown option: $1 (see --help)" ;;
  esac
  shift
done

[[ $WEBSERVER == apache || $WEBSERVER == nginx ]] || die "--webserver must be 'apache' or 'nginx'"
[[ $EUID -eq 0 ]] || die "Run as root: sudo $0 $*"
if [[ -n $ADMIN_USER && -z $ADMIN_PASS ]] || [[ -z $ADMIN_USER && -n $ADMIN_PASS ]]; then
  die "--admin-user and --admin-pass must be given together."
fi
: > "$LOG_FILE"

# ------------------------------- distro ---------------------------------
OS_ID=""; FAMILY=""; WEB_USER=""

detect_distro() {
  [[ -r /etc/os-release ]] || die "/etc/os-release not found; unsupported system."
  . /etc/os-release
  OS_ID="${ID:-unknown}"
  local all=" ${ID:-} ${ID_LIKE:-} "
  if   [[ $all == *" debian "* || $all == *" ubuntu "* ]]; then FAMILY="apt"; WEB_USER="www-data"
  elif [[ $all == *" fedora "* || $all == *" rhel "* || $all == *" centos "* ]]; then FAMILY="dnf"; WEB_USER="apache"
  elif [[ $all == *" arch "* ]]; then FAMILY="pacman"; WEB_USER="http"
  elif [[ $all == *" suse "* ]]; then FAMILY="zypper"; WEB_USER="wwwrun"
  else die "Unsupported distribution: ${OS_ID}"; fi
  [[ $WEBSERVER == nginx && $FAMILY == dnf ]] && WEB_USER="nginx"
  ok "Detected: ${PRETTY_NAME:-$OS_ID} (family: $FAMILY, web server user: $WEB_USER)"
}

pkg_install() {
  case $FAMILY in
    apt)    DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf)    dnf -y install "$@" ;;
    pacman) pacman -S --needed --noconfirm "$@" ;;
    zypper) zypper --non-interactive install --no-recommends "$@" ;;
  esac
}

pkg_update() {
  case $FAMILY in
    apt)    DEBIAN_FRONTEND=noninteractive apt-get update -y ;;
    dnf)    dnf -y makecache ;;
    pacman) pacman -Sy --noconfirm ;;
    zypper) zypper --non-interactive refresh ;;
  esac
}

# --------------------------- prerequisite checks --------------------------

# Confirms the OS's own package repositories are configured and reachable
# before anything else is attempted — a broken/unreachable repo should fail
# loudly here, not halfway through some later, harder-to-diagnose step.
verify_repos() {
  log "Verifying OS package repositories are reachable..."
  if ! pkg_update >/tmp/hcp-repo-check.log 2>&1; then
    cat /tmp/hcp-repo-check.log | tee -a "$LOG_FILE"
    die "Could not refresh package repositories (see output above). Fix your /etc/apt/sources.list (or dnf/pacman/zypper equivalent) before continuing."
  fi
  ok "Package repositories OK."
}

# Detects the GPU vendor via lspci. Returns one of: nvidia, amd, intel, none.
detect_gpu_vendor() {
  have lspci || { echo none; return; }
  local line
  line=$(lspci 2>/dev/null | grep -Ei 'vga|3d controller' | head -1)
  if   [[ $line == *[Nn][Vv][Ii][Dd][Ii][Aa]* ]]; then echo nvidia
  elif [[ $line == *[Aa][Mm][Dd]* || $line == *ATI* ]]; then echo amd
  elif [[ $line == *Intel* ]]; then echo intel
  else echo none; fi
}

# Installs the NVIDIA driver if an NVIDIA GPU is present and nvidia-smi isn't
# already working. The apt/Debian path here matches, step for step, what was
# manually verified earlier against this exact Debian 13 setup. The other
# package families are reasonable best-effort implementations of the same
# idea, but have not been run end-to-end the way the apt path has — if one
# fails, the error it prints should still tell you what to fix by hand.
setup_nvidia_driver() {
  local vendor; vendor=$(detect_gpu_vendor)
  if [[ $vendor != nvidia ]]; then
    log "No NVIDIA GPU detected (vendor: ${vendor}) — skipping driver/CUDA setup."
    return
  fi
  if have nvidia-smi && nvidia-smi >/dev/null 2>&1; then
    ok "NVIDIA GPU detected, driver already working (nvidia-smi responds)."
    return
  fi

  log "NVIDIA GPU detected, but the driver isn't working yet. Installing it..."
  case $FAMILY in
    apt)
      # Matches the verified path: enable contrib/non-free(-firmware), then
      # install Debian's own packaged driver — NOT NVIDIA's own apt repo,
      # which (as of this writing) only ships driver branches too new to
      # support older (e.g. Pascal-generation) GPUs. Debian/Ubuntu's own
      # packaged driver is the safer default across a wider range of cards.
      if [[ -f /etc/apt/sources.list.d/debian.sources ]]; then
        sed -i 's/^Components: main$/Components: main contrib non-free non-free-firmware/' \
          /etc/apt/sources.list.d/debian.sources
      elif [[ -f /etc/apt/sources.list ]]; then
        # Ubuntu equivalent: ensure 'restricted' and 'multiverse' are enabled.
        add-apt-repository -y restricted multiverse 2>/dev/null || true
      fi
      pkg_update
      pkg_install linux-headers-amd64 build-essential nvidia-driver firmware-misc-nonfree 2>/dev/null \
        || pkg_install linux-headers-generic build-essential nvidia-driver-535 2>/dev/null \
        || warn "Could not install an NVIDIA driver package automatically — install one manually."
      ;;
    dnf)
      warn "RHEL/Fedora NVIDIA driver setup is best-effort and untested here — this typically needs the"
      warn "RPM Fusion repo and akmod-nvidia. Attempting a reasonable default; verify it yourself."
      dnf -y install https://download1.rpmfusion.org/free/fedora/rpmfusion-free-release-$(rpm -E %fedora).noarch.rpm 2>/dev/null || true
      dnf -y install https://download1.rpmfusion.org/nonfree/fedora/rpmfusion-nonfree-release-$(rpm -E %fedora).noarch.rpm 2>/dev/null || true
      pkg_install akmod-nvidia xorg-x11-drv-nvidia-cuda 2>/dev/null \
        || warn "Automatic NVIDIA driver install failed on this RHEL/Fedora system — install manually via RPM Fusion."
      ;;
    pacman)
      # Arch carries NVIDIA drivers in the standard repos; no extra repo needed.
      pkg_install nvidia nvidia-utils nvidia-settings 2>/dev/null \
        || warn "Automatic NVIDIA driver install failed on Arch — install the 'nvidia' package manually."
      ;;
    zypper)
      warn "openSUSE NVIDIA driver setup is best-effort and untested here — this typically needs"
      warn "NVIDIA's own openSUSE repo (see https://download.nvidia.com/opensuse/). Attempting a default."
      zypper --non-interactive install x11-video-nvidiaG06 2>/dev/null \
        || warn "Automatic NVIDIA driver install failed on openSUSE — add NVIDIA's repo and install manually."
      ;;
  esac

  if have nvidia-smi && nvidia-smi >/dev/null 2>&1; then
    ok "NVIDIA driver installed and responding."
  else
    warn "Driver packages were installed, but nvidia-smi isn't responding yet — a reboot is very"
    warn "likely required for a freshly installed kernel module to load. Reboot, then re-run this script."
  fi
}

# If a matching CUDA toolkit is needed (so hashcat's CUDA backend, not just
# OpenCL, works) and the companion fix-cuda-toolkit-mismatch.sh script from
# the same project sits alongside this one, run it rather than re-implement
# the same driver/toolkit version-matching logic a second time.
setup_cuda_toolkit() {
  # 'return 0' (not bare 'return') in both guards: a bare return here passes
  # on the failing test's own exit status, which under 'set -e' registers as
  # this function having failed — exactly the bug class that caused every
  # misattributed "[FAIL] Error on line ..." found and fixed elsewhere.
  have nvidia-smi || return 0
  nvidia-smi >/dev/null 2>&1 || return 0
  local companion="${SRC_DIR}/fix-cuda-toolkit-mismatch.sh"
  if [[ -x $companion ]]; then
    log "Running fix-cuda-toolkit-mismatch.sh to install a matching CUDA toolkit..."
    "$companion" --yes || warn "fix-cuda-toolkit-mismatch.sh reported an error — hashcat may fall back to OpenCL-only."
  else
    warn "fix-cuda-toolkit-mismatch.sh not found alongside install.sh — skipping CUDA toolkit setup."
    warn "hashcat will still work via OpenCL; for the (usually modest) CUDA speed gain, see that script."
  fi
}

install_hashcat_if_missing() {
  if have hashcat && hashcat -I >/dev/null 2>&1; then
    ok "hashcat already installed and responding."
    return
  fi
  log "hashcat not found or not responding — installing the distro package..."
  case $FAMILY in
    apt)    pkg_install hashcat ;;
    dnf)    pkg_install hashcat ;;
    pacman) pkg_install hashcat ;;
    zypper) pkg_install hashcat ;;
  esac
  if have hashcat; then
    ok "hashcat installed: $(hashcat --version 2>/dev/null | head -1)"
    warn "This is your distro's packaged build. For the latest version or best GPU-specific"
    warn "optimizations, the official binary release from hashcat.net is an alternative — see the README."
  else
    warn "Could not install hashcat automatically — install it manually before using this panel."
  fi
}

check_prereqs() {
  install_hashcat_if_missing
  setup_nvidia_driver
  setup_cuda_toolkit
}

# ------------------------------ PHP + web server ---------------------------
install_php() {
  log "Installing PHP and required extensions..."
  pkg_update
  case $FAMILY in
    apt)    pkg_install php php-sqlite3 php-cli ;;
    dnf)    pkg_install php php-cli php-pdo php-sodium ;;
    pacman) pkg_install php php-sqlite ;;
    zypper) pkg_install php8 php8-sqlite php8-cli ;;
  esac
  for ext in sqlite posix pcntl sodium; do
    php -m | grep -qi "$ext" || warn "PHP extension '$ext' not detected — install it manually for your distro if features misbehave."
  done
  ok "PHP ready: $(php -v | head -1)"
}

install_webserver() {
  log "Installing web server: $WEBSERVER..."
  case $WEBSERVER in
    apache)
      case $FAMILY in
        apt)
          pkg_install apache2 libapache2-mod-php
          # mod_php requires the prefork MPM, but Debian/Ubuntu ship Apache
          # with the threaded 'event' MPM by default — the two are mutually
          # exclusive, and Apache will flatly refuse to start if both are
          # enabled at once. Installing the package alone doesn't always
          # make this switch for you, so do it explicitly.
          a2dismod mpm_event >/dev/null 2>&1 || true
          a2dismod mpm_worker >/dev/null 2>&1 || true
          a2enmod mpm_prefork >/dev/null 2>&1 || true
          ;;
        dnf)    pkg_install httpd php-fpm ;;
        pacman) pkg_install apache php-apache ;;
        zypper) pkg_install apache2 apache2-mod_php8 ;;
      esac
      ;;
    nginx)
      case $FAMILY in
        apt)    pkg_install nginx php-fpm ;;
        dnf)    pkg_install nginx php-fpm ;;
        pacman) pkg_install nginx php-fpm ;;
        zypper) pkg_install nginx php-fpm ;;
      esac
      ;;
  esac
  ok "$WEBSERVER installed."
}

# ------------------------------ deployment ---------------------------------
deploy_files() {
  log "Deploying application files to ${INSTALL_DIR}..."
  mkdir -p "$INSTALL_DIR"
  # Copy everything except this installer script and any local dev artifacts.
  rsync -a --exclude 'install.sh' --exclude '.git' "$SRC_DIR"/ "$INSTALL_DIR"/ 2>/dev/null \
    || cp -r "$SRC_DIR"/. "$INSTALL_DIR"/
  mkdir -p "$INSTALL_DIR"/data/{hashes,wordlists,rules,jobs,hashcat-home,cracked-files}
  ok "Files deployed."
}

set_permissions() {
  log "Setting ownership and permissions..."
  chown -R "$WEB_USER":"$WEB_USER" "$INSTALL_DIR"/data
  chmod 750 "$INSTALL_DIR"/data "$INSTALL_DIR"/data/{hashes,wordlists,rules,jobs,hashcat-home,cracked-files}
  # config.php must be READABLE by the web user but not WRITABLE by it —
  # if the PHP process is ever compromised, it should not be able to modify
  # its own application code/config. Owning it www-data:www-data (as an
  # earlier version of this script did) fixed the "can't read it at all"
  # bug but left it owner-writable by the very process most worth
  # restricting. root:www-data 640 (owner read/write for root, read-only
  # for the www-data group) gives read access without that write access.
  chown root:"$WEB_USER" "$INSTALL_DIR"/config.php
  chmod 640 "$INSTALL_DIR"/config.php
  ok "Permissions set for user '$WEB_USER'."
}

harden_data_dir() {
  # Written here directly rather than just trusted to already be in the
  # deployed source tree — this is the one Apache-side guard standing
  # between the outside world and panel.db / cracked results, so a missing
  # or stripped .htaccess (e.g. deploying from a git clone that didn't
  # preserve it, or any source other than the official zip) must not
  # silently leave data/ web-servable. nginx doesn't read .htaccess at all;
  # its equivalent protection is the explicit `location` denial already
  # written into its generated server block in configure_nginx().
  log "Ensuring data/ is blocked from direct web access (Apache)..."
  echo "Require all denied" > "$INSTALL_DIR"/data/.htaccess
  chown "$WEB_USER":"$WEB_USER" "$INSTALL_DIR"/data/.htaccess
  chmod 640 "$INSTALL_DIR"/data/.htaccess
  ok "data/.htaccess written (denies all direct requests under data/)."
}

grant_gpu_access() {
  log "Checking GPU device access..."
  local dev="/dev/nvidia0"
  if [[ ! -e $dev ]]; then
    warn "No $dev found — skipping GPU group setup (not using an NVIDIA GPU here?)."
    return
  fi

  # If the device's "other" permission bits already allow read+write, the
  # web server user already has access through those, with no group change
  # needed at all — this is the common case once NVIDIA's own install sets
  # device permissions to 0666.
  local perms
  perms=$(stat -c '%a' "$dev" 2>/dev/null || echo "")
  if [[ ${#perms} -eq 4 ]]; then perms=${perms:1}; fi  # drop a leading setuid/sgid/sticky digit, if any
  local other_bits=${perms: -1}
  if [[ $other_bits == 6 || $other_bits == 7 ]]; then
    ok "$dev already allows read/write for all users (mode $perms) — no group change needed."
    return
  fi

  local grp
  grp=$(stat -c '%G' "$dev" 2>/dev/null || true)
  if [[ -z $grp ]]; then
    warn "Could not determine the owning group of $dev; add $WEB_USER to it manually if jobs can't reach the GPU."
    return
  fi

  # Never auto-add the web server user to a group that grants far more than
  # device access — root above all, but any of these is a bad trade for
  # "can run hashcat." If NVIDIA's own install didn't set up a dedicated
  # group (video/render, typically), the right fix is a udev rule, not
  # widening one of these.
  local dangerous_groups=(root wheel sudo adm shadow disk)
  local g
  for g in "${dangerous_groups[@]}"; do
    if [[ $grp == "$g" ]]; then
      warn "$dev is owned by group '$grp' — refusing to add '$WEB_USER' to it automatically."
      warn "Group '$grp' grants far more than GPU access; widening it is not a safe trade."
      warn "Instead, create a udev rule that puts just this device in a dedicated group:"
      warn "  echo 'KERNEL==\"nvidia*\", GROUP=\"video\", MODE=\"0660\"' | sudo tee /etc/udev/rules.d/70-nvidia-gpu.rules"
      warn "  sudo udevadm control --reload-rules && sudo udevadm trigger"
      warn "  sudo usermod -aG video $WEB_USER"
      warn "(then restart the web server and re-check $dev's group with: stat -c '%G' $dev)"
      return
    fi
  done

  usermod -aG "$grp" "$WEB_USER"
  ok "Added '$WEB_USER' to group '$grp' (owner of $dev)."
}

# ------------------------------ encryption key -----------------------------
ENC_KEY=""
generate_key() {
  log "Generating the libsodium encryption key..."
  ENC_KEY=$(php -r "echo base64_encode(sodium_crypto_secretbox_keygen());")
  [[ -n $ENC_KEY ]] || die "Key generation failed — is the 'sodium' PHP extension installed?"
  local keyfile="${INSTALL_DIR}/.encryption-key.txt"
  printf '%s\n' "$ENC_KEY" > "$keyfile"
  chmod 600 "$keyfile"
  warn "Key saved to ${keyfile} (root-only) as a convenience copy."
  warn "BACK THIS UP somewhere separate from this server — losing it makes cracked results unrecoverable."
  ok "Encryption key generated."
}

# ------------------------------ TLS cert ------------------------------------
CERT_PATH="/etc/ssl/certs/hashcat-panel.crt"
KEY_PATH="/etc/ssl/private/hashcat-panel.key"
generate_cert() {
  if [[ $USE_HTTPS -eq 0 ]]; then
    warn "--http given: skipping TLS entirely. Login and session cookies will cross the network in"
    warn "cleartext. Only do this on localhost or a network you fully trust (e.g. an isolated lab VLAN)."
    return
  fi
  if [[ -f $CERT_PATH && -f $KEY_PATH ]]; then
    ok "Existing TLS cert found at ${CERT_PATH}, reusing it."
    return
  fi
  log "Generating a self-signed TLS certificate for ${SERVERNAME}..."
  mkdir -p "$(dirname "$CERT_PATH")" "$(dirname "$KEY_PATH")"
  openssl req -x509 -nodes -days 825 -newkey rsa:2048 \
    -subj "/CN=${SERVERNAME}" \
    -keyout "$KEY_PATH" -out "$CERT_PATH" >/dev/null 2>&1
  chmod 640 "$KEY_PATH"
  ok "Self-signed certificate created (valid 825 days). Replace with a real cert for anything beyond a private LAN."
}

# ------------------------------ vhost config --------------------------------
build_allow_directive() {
  local ips="127.0.0.1 ::1"
  if [[ -n $ALLOW_CIDR ]]; then
    ips="$ips $(echo "$ALLOW_CIDR" | tr ',' ' ')"
  fi
  echo "$ips"
}

configure_apache() {
  log "Writing Apache virtual host..."
  local allow; allow=$(build_allow_directive)
  local confdir
  if [[ $FAMILY == apt ]]; then
    confdir="/etc/apache2/sites-available"
    a2enmod headers >/dev/null 2>&1 || true
    if [[ $USE_HTTPS -eq 1 ]]; then
      a2enmod ssl >/dev/null 2>&1
      if [[ ! -e /etc/apache2/mods-enabled/ssl.load ]]; then
        warn "Could not confirm mod_ssl is enabled (no ssl.load in mods-enabled)."
        warn "The vhost about to be written uses SSLEngine, which will fail to start without it."
        warn "Run 'sudo a2enmod ssl' yourself and check its output before retrying."
      fi
    fi
  else
    confdir="/etc/httpd/conf.d"   # RHEL-style; Arch/openSUSE paths vary, adjust if needed
  fi
  mkdir -p "$confdir"
  local vhost="${confdir}/hashcat-panel.conf"
  local port="$HTTPS_PORT"; [[ $USE_HTTPS -eq 0 ]] && port="$HTTP_PORT"

  {
    echo "<VirtualHost *:${port}>"
    echo "    ServerName ${SERVERNAME}"
    echo "    DocumentRoot ${INSTALL_DIR}"
    echo
    echo "    <Directory ${INSTALL_DIR}>"
    echo "        AllowOverride All"
    echo "        Require ip ${allow}"
    echo "    </Directory>"
    echo
    echo "    SetEnv HASHCAT_PANEL_KEY \"${ENC_KEY}\""
    if [[ $USE_HTTPS -eq 1 ]]; then
      echo
      echo "    SSLEngine on"
      echo "    SSLCertificateFile ${CERT_PATH}"
      echo "    SSLCertificateKeyFile ${KEY_PATH}"
    fi
    echo "</VirtualHost>"
  } > "$vhost"

  if ! grep -q "Listen ${port}" /etc/apache2/ports.conf 2>/dev/null; then
    # Apache only treats '#' as a comment when it's the FIRST character on a
    # line — a trailing "Listen 8443  # comment" is parsed as 6 separate
    # arguments to Listen, not 1, and fails with "Listen requires 1 or 2
    # arguments." The marker must be its own line, matched by uninstall.sh
    # removing it together with the line right after it.
    { echo "# added by hashcat-panel installer"; echo "Listen ${port}"; } \
      >> /etc/apache2/ports.conf 2>/dev/null || true
  fi

  if [[ $FAMILY == apt ]]; then
    a2ensite hashcat-panel >/dev/null 2>&1 || true
    log "Testing Apache's config before (re)starting it..."
    if ! apache2ctl configtest 2>&1 | tee -a "$LOG_FILE"; then
      die "Apache's own config test failed (see the exact error just above, and in $LOG_FILE). Fix that, then rerun install.sh — nothing past this point has run yet."
    fi
    systemctl restart apache2
  else
    log "Testing Apache's config before (re)starting it..."
    if ! httpd -t 2>&1 | tee -a "$LOG_FILE"; then
      die "Apache's own config test failed (see the exact error just above, and in $LOG_FILE). Fix that, then rerun install.sh — nothing past this point has run yet."
    fi
    systemctl restart httpd
  fi
  ok "Apache configured and reloaded. Vhost: $vhost"
}

configure_nginx() {
  log "Writing nginx server block..."
  local allow_lines=""
  for ip in $(build_allow_directive); do allow_lines+="    allow ${ip};\n"; done

  local confdir conf
  if [[ $FAMILY == apt ]]; then confdir="/etc/nginx/sites-available"; else confdir="/etc/nginx/conf.d"; fi
  mkdir -p "$confdir"
  conf="${confdir}/hashcat-panel.conf"

  local phpsock
  phpsock=$(find /run/php /var/run/php -name '*.sock' 2>/dev/null | head -1)
  [[ -z $phpsock ]] && phpsock="/run/php/php-fpm.sock"

  local port="$HTTPS_PORT"; [[ $USE_HTTPS -eq 0 ]] && port="$HTTP_PORT"
  local listen_line="listen ${port} ssl;"
  local ssl_lines="    ssl_certificate ${CERT_PATH};\n    ssl_certificate_key ${KEY_PATH};\n"
  if [[ $USE_HTTPS -eq 0 ]]; then
    listen_line="listen ${port};"
    ssl_lines=""
  fi

  cat > "$conf" <<EOF
server {
    ${listen_line}
    server_name ${SERVERNAME};
    root ${INSTALL_DIR};
    index index.php;

$(echo -e "$allow_lines")    deny all;

$(echo -e "$ssl_lines")    fastcgi_param HASHCAT_PANEL_KEY "${ENC_KEY}";

    # nginx tries regex locations in the order they appear in the file and
    # stops at the first match — these deny rules MUST come before the
    # .php handler below, or a request for e.g. /data/anything.php would
    # match \.php\$ first and be handed to PHP-FPM instead of being denied.
    location ~ /\.(?!well-known) { deny all; }
    location ~ ^/(data|includes|bin)/ { deny all; }
    location ~ \.(sql|log)\$ { deny all; }

    location ~ \.php\$ {
        fastcgi_pass unix:${phpsock};
        fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;
        include fastcgi_params;
    }
}
EOF

  if [[ $FAMILY == apt ]]; then
    ln -sf "$conf" /etc/nginx/sites-enabled/hashcat-panel.conf
  fi
  warn "nginx's fastcgi_param can't reliably pass HASHCAT_PANEL_KEY into PHP-FPM on all setups —"
  warn "verify it's visible with: sudo -u $WEB_USER php -r 'var_dump(getenv(\"HASHCAT_PANEL_KEY\"));'"
  warn "If it prints bool(false), add instead to your php-fpm pool .conf: env[HASHCAT_PANEL_KEY] = ${ENC_KEY}"

  systemctl reload nginx || systemctl restart nginx
  systemctl reload php-fpm 2>/dev/null || systemctl restart php-fpm 2>/dev/null || true
  ok "nginx configured and reloaded. Server block: $conf"
}

# ------------------------------ admin account --------------------------------
create_admin() {
  log "Creating the first admin account..."
  cd "$INSTALL_DIR"
  # Run as the web user, not root: this is what creates data/panel.db (via
  # the app's own lazy schema-init on first use), and a database file
  # created here by root — since this whole script runs under sudo — would
  # end up unreadable/unwritable by www-data for every single request
  # afterward, breaking the entire panel the moment you try to log in.
  if [[ -n $ADMIN_USER && -n $ADMIN_PASS ]]; then
    if printf '%s\n%s\n' "$ADMIN_USER" "$ADMIN_PASS" | runuser -u "$WEB_USER" -- php bin/create_admin.php; then
      ok "Admin account '${ADMIN_USER}' created."
    else
      warn "Admin creation failed (username may already exist) — create one manually with: runuser -u $WEB_USER -- php ${INSTALL_DIR}/bin/create_admin.php"
    fi
  else
    echo
    log "No --admin-user/--admin-pass given — create the first admin account now:"
    runuser -u "$WEB_USER" -- php bin/create_admin.php || warn "Admin creation failed or was skipped — run manually later: runuser -u $WEB_USER -- php ${INSTALL_DIR}/bin/create_admin.php"
  fi
}

# ------------------------------ summary ---------------------------------------
print_summary() {
  echo
  ok "Installation complete."
  if [[ $USE_HTTPS -eq 1 ]]; then
    echo "  URL:          https://${SERVERNAME}:${HTTPS_PORT}"
  else
    echo "  URL:          http://${SERVERNAME}:${HTTP_PORT}"
  fi
  echo "  Install dir:  ${INSTALL_DIR}"
  echo "  Web server:   ${WEBSERVER} (running as ${WEB_USER})"
  echo "  Key backup:   ${INSTALL_DIR}/.encryption-key.txt (back this up, then consider deleting it)"
  echo "  Log:          ${LOG_FILE}"
  echo
  warn "Reminders:"
  warn "  - Add '${SERVERNAME}' to your /etc/hosts or DNS if it isn't resolvable yet."
  if [[ $USE_HTTPS -eq 1 ]]; then
    warn "  - This cert is self-signed; your browser will warn on first visit — that's expected on a LAN."
  else
    warn "  - Running over plain HTTP: do not expose this beyond localhost/a fully trusted network."
  fi
  warn "  - Restrict network access further at your firewall/router if this box isn't already isolated."
}

# ================================== main =======================================
detect_distro
verify_repos

echo
echo "This will install hashcat-panel with:"
echo "  Web server:    $WEBSERVER"
echo "  Install dir:   $INSTALL_DIR"
echo "  Server name:   $SERVERNAME"
if [[ $USE_HTTPS -eq 1 ]]; then
  echo "  Mode:          HTTPS (self-signed cert), port $HTTPS_PORT"
else
  echo "  Mode:          HTTP, no encryption in transit, port $HTTP_PORT  <-- see warning below"
fi
echo "  Extra allow:   ${ALLOW_CIDR:-(none — only 127.0.0.1/::1)}"
echo
echo "Also, if missing: installs hashcat from your distro's repos, and — if an NVIDIA GPU is"
echo "detected but its driver isn't working — attempts to install the driver and a matching"
echo "CUDA toolkit. A driver install commonly requires a REBOOT before the GPU actually works."
echo
if [[ $USE_HTTPS -eq 0 ]]; then
  warn "You passed --http: credentials and session cookies will be sent in cleartext."
  warn "Only proceed if this is localhost or a fully trusted, isolated network."
fi
if [[ $ASSUME_YES -ne 1 ]]; then
  read -r -p "Continue? (yes/no): " ans
  [[ $ans == "yes" ]] || die "Aborted by user."
fi

check_prereqs
install_php
install_webserver
deploy_files
set_permissions
harden_data_dir
grant_gpu_access
generate_key
generate_cert
if [[ $WEBSERVER == apache ]]; then configure_apache; else configure_nginx; fi
create_admin
print_summary
