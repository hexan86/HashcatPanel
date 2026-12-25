#!/usr/bin/env bash
# =============================================================================
# fix-cuda-toolkit-mismatch.sh
#
# Fixes the "unsupported PTX version" / cuLinkAddData error hashcat throws
# when the installed CUDA *toolkit* (nvrtc/ptxas) is newer than the CUDA
# level your installed *driver* actually supports.
#
# What it does:
#   1. Reads the CUDA version your current NVIDIA driver reports (via
#      nvidia-smi), e.g. "12.4".
#   2. Removes the mismatched toolkit install (default: /usr/local/cuda-12.9)
#      and its ld.so.conf.d entry, WITHOUT touching the driver itself.
#   3. Downloads the matching CUDA toolkit runfile from NVIDIA for that
#      version, toolkit-only (no bundled driver installed).
#   4. Points the dynamic linker and PATH/LD_LIBRARY_PATH at the new
#      toolkit path.
#   5. Verifies libnvrtc is found and, if hashcat is installed, reruns a
#      quick MD5 benchmark to confirm the CUDA backend now works.
#
# Usage:
#   sudo ./fix-cuda-toolkit-mismatch.sh                  # auto-detect version
#   sudo ./fix-cuda-toolkit-mismatch.sh --cuda-version 12.4.1 --driver-build 550.54.15
#   sudo ./fix-cuda-toolkit-mismatch.sh --old-toolkit /usr/local/cuda-12.9
#
# Notes:
#   * Needs NVIDIA's published runfile filename for the chosen version. If
#     auto-detection can't map your driver's CUDA level to a known runfile,
#     the script tells you and lets you pass --cuda-version/--driver-build
#     explicitly (look them up at https://developer.nvidia.com/cuda-toolkit-archive).
#   * Does NOT touch your NVIDIA driver. Your existing `nvidia-smi` driver
#     stays exactly as it is.
# =============================================================================

set -Eeuo pipefail

# ------------------------------ defaults -------------------------------------
CUDA_VERSION=""          # e.g. 12.4.1  (full toolkit version in the filename)
DRIVER_BUILD=""          # e.g. 550.54.15 (bundled driver build in the filename)
OLD_TOOLKIT_PATH=""      # auto-detected if empty
NEW_TOOLKIT_BASE="/usr/local"
TMPDIR_FOR_INSTALL="${HOME:-/root}/cuda_fix_tmp"
LOG_FILE="/var/log/fix-cuda-toolkit-mismatch.log"
ASSUME_YES=0

# Known-good mappings for common driver CUDA levels (extend as needed).
# Format: "driver_cuda_version|toolkit_version|bundled_driver_build"
declare -A KNOWN_RUNFILES=(
  ["12.4"]="12.4.1|550.54.15"
  ["12.3"]="12.3.2|545.23.08"
  ["12.2"]="12.2.2|535.104.05"
  ["12.1"]="12.1.1|530.30.02"
  ["12.0"]="12.0.1|525.85.12"
  ["11.8"]="11.8.0|520.61.05"
)

# ------------------------------- helpers -------------------------------------
c_red=$'\e[31m'; c_grn=$'\e[32m'; c_ylw=$'\e[33m'; c_blu=$'\e[34m'; c_off=$'\e[0m'
log()  { printf '%s[%(%F %T)T] %s%s\n' "$c_blu" -1 "$*" "$c_off" | tee -a "$LOG_FILE"; }
ok()   { printf '%s[ OK ] %s%s\n'  "$c_grn" "$*" "$c_off" | tee -a "$LOG_FILE"; }
warn() { printf '%s[WARN] %s%s\n'  "$c_ylw" "$*" "$c_off" | tee -a "$LOG_FILE"; }
die()  { printf '%s[FAIL] %s%s\n'  "$c_red" "$*" "$c_off" | tee -a "$LOG_FILE" >&2; exit 1; }

trap 'die "Error on line $LINENO (exit code $?). See $LOG_FILE"' ERR

need_root() { [[ $EUID -eq 0 ]] || die "Run as root: sudo $0 $*"; }
have()      { command -v "$1" >/dev/null 2>&1; }

usage() {
  sed -n '2,30p' "$0"
  exit 0
}

while [[ $# -gt 0 ]]; do
  case $1 in
    --cuda-version)   CUDA_VERSION="${2:?}"; shift ;;
    --driver-build)   DRIVER_BUILD="${2:?}"; shift ;;
    --old-toolkit)    OLD_TOOLKIT_PATH="${2:?}"; shift ;;
    --yes|-y)         ASSUME_YES=1 ;;
    -h|--help)        usage ;;
    *) die "Unknown option: $1 (use --help)" ;;
  esac
  shift
done

need_root "$@"
mkdir -p "$(dirname "$LOG_FILE")"
: > "$LOG_FILE"

# --------------------------- sanity checks -----------------------------------
have nvidia-smi || die "nvidia-smi not found. Install/verify the NVIDIA driver first."

log "Querying driver-supported CUDA version..."
DRIVER_CUDA="$(nvidia-smi 2>/dev/null | grep -oP 'CUDA Version:\s*\K[0-9]+\.[0-9]+' | head -1 || true)"
[[ -n $DRIVER_CUDA ]] || die "Could not parse 'CUDA Version' from nvidia-smi output. Run 'nvidia-smi' manually and check it prints a 'CUDA Version: X.Y' line."
ok "Driver supports up to CUDA ${DRIVER_CUDA}."

if [[ -z $CUDA_VERSION || -z $DRIVER_BUILD ]]; then
  mapping="${KNOWN_RUNFILES[$DRIVER_CUDA]:-}"
  if [[ -z $mapping ]]; then
    die "No known toolkit runfile mapped for driver CUDA ${DRIVER_CUDA}.
Look up a matching 'local_installers' runfile at
https://developer.nvidia.com/cuda-toolkit-archive and rerun with:
  sudo $0 --cuda-version <X.Y.Z> --driver-build <nnn.nn.nn>"
  fi
  CUDA_VERSION="${CUDA_VERSION:-${mapping%%|*}}"
  DRIVER_BUILD="${DRIVER_BUILD:-${mapping##*|}}"
fi
ok "Target toolkit: CUDA ${CUDA_VERSION} (runfile driver build ${DRIVER_BUILD}, not installed)"

RUNFILE="cuda_${CUDA_VERSION}_${DRIVER_BUILD}_linux.run"
MAJOR_MINOR="${CUDA_VERSION%.*}"               # e.g. 12.4
NEW_TOOLKIT_PATH="${NEW_TOOLKIT_BASE}/cuda-${MAJOR_MINOR}"

# Auto-detect the mismatched toolkit to remove, if not given.
if [[ -z $OLD_TOOLKIT_PATH ]]; then
  OLD_TOOLKIT_PATH=$(find /usr/local -maxdepth 1 -type d -name 'cuda-*' \
                      ! -name "cuda-${MAJOR_MINOR}" 2>/dev/null | sort -V | tail -1 || true)
fi

echo
echo "This will:"
echo "  - Remove toolkit at: ${OLD_TOOLKIT_PATH:-<none found>}"
echo "  - Install toolkit-only CUDA ${CUDA_VERSION} to: ${NEW_TOOLKIT_PATH}"
echo "  - Leave your NVIDIA driver untouched"
echo
if [[ $ASSUME_YES -ne 1 ]]; then
  read -r -p "Continue? (yes/no): " ans
  [[ $ans == "yes" ]] || die "Aborted by user."
fi

# ------------------------- remove mismatched toolkit --------------------------
if [[ -n $OLD_TOOLKIT_PATH && -d $OLD_TOOLKIT_PATH ]]; then
  log "Removing old toolkit: ${OLD_TOOLKIT_PATH}"
  rm -rf "${OLD_TOOLKIT_PATH}"
else
  warn "No old toolkit directory found to remove; continuing."
fi

rm -f /etc/ld.so.conf.d/cuda.conf
rm -f /etc/profile.d/cuda.sh
ok "Cleared previous CUDA linker/profile entries."

# ------------------------------ download --------------------------------------
mkdir -p "$TMPDIR_FOR_INSTALL"
cd "$TMPDIR_FOR_INSTALL"

URL="https://developer.download.nvidia.com/compute/cuda/${CUDA_VERSION}/local_installers/${RUNFILE}"
if [[ ! -f $RUNFILE ]]; then
  log "Downloading ${RUNFILE} ..."
  if have curl; then
    curl -fL --retry 5 -o "$RUNFILE" "$URL" || die "Download failed. Verify the URL manually: $URL"
  elif have wget; then
    wget -c -O "$RUNFILE" "$URL" || die "Download failed. Verify the URL manually: $URL"
  else
    die "Neither curl nor wget is installed. Run: sudo apt install -y wget"
  fi
else
  log "Found existing ${RUNFILE} in ${TMPDIR_FOR_INSTALL}, reusing it."
fi

sz=$(stat -c %s "$RUNFILE" 2>/dev/null || echo 0)
[[ $sz -gt 500000000 ]] || die "Downloaded file looks too small (${sz} bytes). Re-download and retry."
chmod +x "$RUNFILE"
ok "Runfile ready (${sz} bytes)."

# --------------------------------- install -------------------------------------
log "Checking /tmp and install target free space..."
df -h /tmp "$NEW_TOOLKIT_BASE" | tee -a "$LOG_FILE"

log "Installing CUDA ${CUDA_VERSION} toolkit ONLY (no driver, no OpenGL libs) to ${NEW_TOOLKIT_PATH} ..."
install_ok=0
./"$RUNFILE" --silent --toolkit \
  --toolkitpath="${NEW_TOOLKIT_PATH}" \
  --no-opengl-libs \
  --tmpdir="$TMPDIR_FOR_INSTALL" \
  2>&1 | tee -a "$LOG_FILE" && install_ok=1

if [[ $install_ok -ne 1 ]]; then
  if grep -qi "gcc version" /var/log/cuda-installer.log 2>/dev/null; then
    warn "Installer refused due to a host GCC version check. This check only affects nvcc"
    warn "(compiling your own CUDA C/C++ code); hashcat's nvrtc backend compiles its"
    warn "kernels at runtime and does not use your system gcc, so it is safe to skip."
    log "Retrying with --override to bypass the compiler check..."
    install_ok=0
    ./"$RUNFILE" --silent --toolkit \
      --toolkitpath="${NEW_TOOLKIT_PATH}" \
      --no-opengl-libs \
      --override \
      --tmpdir="$TMPDIR_FOR_INSTALL" \
      2>&1 | tee -a "$LOG_FILE" && install_ok=1
  fi
fi

[[ $install_ok -eq 1 ]] \
  || die "Toolkit install failed. Check ${LOG_FILE} and /var/log/cuda-installer.log for details."

[[ -d $NEW_TOOLKIT_PATH ]] || die "Install reported success but ${NEW_TOOLKIT_PATH} is missing."
ok "Toolkit installed at ${NEW_TOOLKIT_PATH}."

# ------------------------------ wire it up -------------------------------------
log "Registering library path and environment..."
echo "${NEW_TOOLKIT_PATH}/lib64" > /etc/ld.so.conf.d/cuda.conf
ldconfig

cat > /etc/profile.d/cuda.sh <<EOF
export PATH=${NEW_TOOLKIT_PATH}/bin\${PATH:+:\${PATH}}
export LD_LIBRARY_PATH=${NEW_TOOLKIT_PATH}/lib64\${LD_LIBRARY_PATH:+:\${LD_LIBRARY_PATH}}
EOF
# shellcheck disable=SC1091
source /etc/profile.d/cuda.sh

NVRTC_FOUND=$(ldconfig -p | grep -c nvrtc || true)
if [[ $NVRTC_FOUND -gt 0 ]]; then
  ok "libnvrtc registered in the dynamic linker cache:"
  ldconfig -p | grep nvrtc | tee -a "$LOG_FILE"
else
  warn "libnvrtc not found after install; something may have gone wrong."
fi

if have nvcc; then
  ok "nvcc reports: $(nvcc --version | tail -1)"
fi

# --------------------------- quick hashcat check --------------------------------
if have hashcat; then
  log "Running a quick hashcat MD5 benchmark to confirm the CUDA backend works..."
  if hashcat -b -m 0 2>&1 | tee -a "$LOG_FILE" | grep -qi "Unsupported .version"; then
    warn "PTX version mismatch still present. The driver's CUDA level and toolkit may still not match."
    warn "Re-check 'nvidia-smi' CUDA Version vs the toolkit version just installed (${CUDA_VERSION})."
  else
    ok "hashcat ran without the PTX mismatch error. Check the output above for the CUDA API line."
  fi
else
  warn "hashcat not found on PATH; skipping verification benchmark."
fi

echo
ok "Done. Open a new shell (or 'source /etc/profile.d/cuda.sh') to pick up the new PATH."
echo "Log saved to: ${LOG_FILE}"
