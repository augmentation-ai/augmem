#!/bin/sh
# Universal sovereign installer for https://augmentationai.com/download/
# Pure POSIX /bin/sh (runs cleanly under dash, ash, macOS /bin/sh, and bash).
# (#25066 Sec 4: top-of-file AUG_READONLY_GATE, ancestor-walking symlink refusal,
#  and tar -tvzf member-type guard rejecting symlinks, hardlinks, devices, and FIFOs.)
# Supports: augmem (AGPL-3.0-or-later), vpqn (AGPL-3.0-or-later),
#           augnet (Apache-2.0), opencancer (MIT), augshell (AGPL-3.0-or-later).
# Platforms: Linux (x86_64, aarch64), WSL, macOS (x86_64, arm64).
# Security: HTTPS-only, SHA256SUMS-first resolution, strict SHA-256 verification,
#           tar path-traversal + member-type guard, ancestor-walking symlink refusal,
#           non-root safe ($HOME/.local default).
# Contact: admin@augmentationai.com
set -eu
umask 077

# #25066 Section 4: fail-closed AUG_READONLY_GATE BEFORE any argument parsing
if [ "${AUG_READONLY_GATE+x}" = "x" ]; then
  case "${AUG_READONLY_GATE}" in
    ""|"0") ;;
    *)
      printf 'REFUSE: AUG_READONLY_GATE blocks install.sh (rc=64)\n' >&2
      exit 64
      ;;
  esac
  if printf '%s' "${AUG_READONLY_GATE}" | LC_ALL=C grep -q '[[:cntrl:][:space:]]'; then
    printf 'REFUSE: AUG_READONLY_GATE contains control/whitespace (rc=64)\n' >&2
    exit 64
  fi
fi

DEFAULT_BASE_URL="https://augmentationai.com/download"
DEFAULT_PRODUCT="augmem"

PRODUCT="$DEFAULT_PRODUCT"
PRODUCT_SET=0
ALLOW_AAR=0
VERSION=""
PREFIX=""
BASE_URL="$DEFAULT_BASE_URL"
LOCAL_DIR=""
DRY_RUN=0
TMP_WORK=""

usage() {
  cat <<'EOF'
Augmentation AI Sovereign Installer (https://augmentationai.com/download/)

Usage: install.sh [PRODUCT] [OPTIONS]
  PRODUCT           Optional positional product name (same as --product NAME)
  --product NAME    Product to install: augmem | vpqn | augnet | opencancer | augshell
                    (default: augmem)
  --version VER     Version tag (default: pinned version for product)
  --prefix DIR      Install prefix (default: $HOME/.local; non-root safe)
  --base-url URL    HTTPS download base URL (default: https://augmentationai.com/download)
  --local-dir DIR   Air-gapped local directory containing artifacts + SHA256SUMS
  --aar             For --product vpqn: explicitly select Android .aar library (overrides desktop tarball if both present)
  --dry-run         Fetch/read SHA256SUMS and resolve real artifact URL without writing --prefix
  -h, --help        Show this help message

Contact: admin@augmentationai.com
EOF
}

die() {
  printf 'ERROR: %s\n' "$1" >&2
  exit "${2:-1}"
}

strip_trailing_slashes() {
  p="$1"
  while [ "$p" != "/" ]; do
    case "$p" in
      */) p="${p%/}" ;;
      *) break ;;
    esac
  done
  printf '%s\n' "$p"
}

check_no_symlink_chain() {
  p="$1"
  [ -n "$p" ] || die "empty path rejected" 2
  case "/${p}/" in
    */../*) die "parent traversal in path rejected: $p" 2 ;;
  esac
  p="$(strip_trailing_slashes "$p")"
  cur="$p"
  while [ -n "$cur" ] && [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    if [ -L "$cur" ]; then
      die "symlink in path chain rejected: $cur" 2
    fi
    parent="$(dirname -- "$cur")"
    [ "$parent" != "$cur" ] || break
    cur="$parent"
  done
}

default_version_for() {
  case "$1" in
    augmem)     printf 'v0.3.1\n' ;;
    vpqn)       printf 'v0.1.1\n' ;;
    augnet)     printf 'v0.1.0-alpha\n' ;;
    opencancer) printf 'v0.1.0\n' ;;
    augshell)   printf 'v0.4.0-alpha\n' ;;
    *)          return 1 ;;
  esac
}

default_license_for() {
  case "$1" in
    augmem|vpqn|augshell)        printf 'AGPL-3.0-or-later\n' ;;
    augnet)                      printf 'Apache-2.0\n' ;;
    opencancer)                  printf 'MIT\n' ;;
    *)                           return 1 ;;
  esac
}

detect_platform() {
  os_raw="${AUG_UNAME_S:-$(uname -s)}"
  arch_raw="${AUG_UNAME_M:-$(uname -m)}"
  rel_raw="${AUG_UNAME_R:-$(uname -r 2>/dev/null || true)}"
  is_wsl=0

  case "$os_raw" in
    Linux)
      if ([ -r /proc/version ] && grep -qiE 'microsoft|wsl' /proc/version) \
         || printf '%s\n' "$rel_raw" | grep -qiE 'microsoft|wsl'; then
        is_wsl=1
      fi
      case "$arch_raw" in
        x86_64|amd64)   TARGET_TRIPLE="x86_64-unknown-linux-gnu" ;;
        aarch64|arm64)  TARGET_TRIPLE="aarch64-unknown-linux-gnu" ;;
        *)              die "unsupported Linux arch: $arch_raw" 2 ;;
      esac
      if [ "$is_wsl" -eq 1 ]; then
        PLATFORM_TAG="wsl-${TARGET_TRIPLE}"
      else
        PLATFORM_TAG="linux-${TARGET_TRIPLE}"
      fi
      ;;
    Darwin)
      case "$arch_raw" in
        arm64|aarch64)  TARGET_TRIPLE="aarch64-apple-darwin" ;;
        x86_64|amd64)   TARGET_TRIPLE="x86_64-apple-darwin" ;;
        *)              die "unsupported macOS arch: $arch_raw" 2 ;;
      esac
      PLATFORM_TAG="macos-${TARGET_TRIPLE}"
      ;;
    *)
      die "unsupported OS: $os_raw (supported: Linux, WSL, macOS)" 2
      ;;
  esac
}

require_https_url() {
  url="$1"
  case "$url" in
    https://*) ;;
    *) die "HTTPS-only policy rejected non-HTTPS URL: $url" 2 ;;
  esac
  case "/${url}/" in
    */../*) die "URL traversal rejected: $url" 2 ;;
  esac
  if printf '%s' "$url" | LC_ALL=C grep -q '[[:space:][:cntrl:]]'; then
    die "malformed URL rejected" 2
  fi
  if [ "$(printf '%s\n' "$url" | wc -l)" -ne 1 ]; then
    die "multiline URL rejected" 2
  fi
}

validate_version() {
  v="$1"
  if ! printf '%s\n' "$v" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z._-]+)?$'; then
    die "invalid version format: $v (expected vX.Y.Z[-pre])" 2
  fi
}

validate_safe_filename() {
  fn="$1"
  case "$fn" in
    ""|*/*|*..*|-*) die "unsafe artifact filename rejected: $fn" 2 ;;
  esac
  if ! printf '%s\n' "$fn" | LC_ALL=C grep -Eq '^[0-9A-Za-z._-]+$'; then
    die "disallowed characters in filename: $fn" 2
  fi
}

sha256_file() {
  f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$f" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -- "$f" | awk '{print $1}'
  else
    die "neither sha256sum nor shasum found on PATH" 2
  fi
}

sums_has_file() {
  sums_file="$1"
  want_name="$2"
  awk -v target="$want_name" '
    $0 ~ /^[[:space:]]*$/ { next }
    ($2 == target || $2 == ("*" target) || $2 == ("./" target)) && (length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/) {
      found = 1
      exit 0
    }
    END { if (!found) exit 1 }
  ' "$sums_file"
}

verify_sha256sums() {
  sums_file="$1"
  target_file="$2"
  target_name="$(basename -- "$target_file")"
  validate_safe_filename "$target_name"
  expected="$(awk -v target="$target_name" '
    $0 ~ /^[[:space:]]*$/ { next }
    $2 == target || $2 == ("*" target) || $2 == ("./" target) {
      print $1
      found = 1
      exit 0
    }
    END { if (!found) exit 1 }
  ' "$sums_file")" || die "artifact $target_name not listed in SHA256SUMS" 2

  if ! printf '%s\n' "$expected" | LC_ALL=C grep -Eq '^[0-9a-fA-F]{64}$'; then
    die "malformed SHA-256 entry in SHA256SUMS for $target_name" 2
  fi

  actual="$(sha256_file "$target_file" | tr 'A-F' 'a-f')"
  expected_lc="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
  if [ "$actual" != "$expected_lc" ]; then
    die "SHA-256 mismatch for $target_name (expected $expected_lc, got $actual)" 2
  fi
  printf 'SHA256_VERIFIED file=%s sha256=%s\n' "$target_name" "$actual"
}

verify_tar_entries_safe() {
  archive_file="$1"
  list_v="${TMP_WORK}/tar_tv.list"
  list_n="${TMP_WORK}/tar_t.list"
  tar -tvzf "$archive_file" > "$list_v"
  tar -tzf "$archive_file" > "$list_n"

  # ONLY regular files (-) and directories (d) allowed; reject symlinks, hardlinks, devices, FIFOs.
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    case "$line" in
      -*|d*) ;;
      *) die "unsafe tar member type rejected: $line" 2 ;;
    esac
  done < "$list_v"

  while IFS= read -r entry; do
    case "$entry" in
      /*|*../*|..|*/..)
        die "unsafe tar path rejected: $entry" 2
        ;;
    esac
  done < "$list_n"
}

fetch_https() {
  url="$1"
  out="$2"
  require_https_url "$url"
  if command -v curl >/dev/null 2>&1; then
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
      --max-redirs 3 --connect-timeout 15 --max-time 300 \
      --output "$out" -- "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget --quiet --https-only --secure-protocol=TLSv1_2 --max-redirect=3 \
      --timeout=15 -O "$out" -- "$url"
  else
    die "neither curl nor wget found on PATH" 2
  fi
}

obtain_artifact() {
  fname="$1"
  dest="$2"
  validate_safe_filename "$fname"
  if [ -n "$LOCAL_DIR" ]; then
    check_no_symlink_chain "${LOCAL_DIR}/${fname}"
    [ -f "${LOCAL_DIR}/${fname}" ] || die "missing local artifact: ${LOCAL_DIR}/${fname}" 2
    cp -- "${LOCAL_DIR}/${fname}" "$dest"
  else
    fetch_https "${BASE_URL}/${PRODUCT}/${VERSION}/${fname}" "$dest"
  fi
}

resolve_primary_artifact() {
  sums_file="$1"
  ver_plain="${VERSION#v}"
  ARTIFACT_NAME=""
  ARTIFACT_KIND=""

  # Explicit Android .aar opt-in for vpqn MUST win even on a mixed SHA256SUMS manifest.
  if [ "$PRODUCT" = "vpqn" ] && [ "$ALLOW_AAR" -eq 1 ]; then
    for cand in "vpqn-${VERSION}.aar" "vpqn-${ver_plain}.aar"; do
      if sums_has_file "$sums_file" "$cand"; then
        ARTIFACT_NAME="$cand"
        ARTIFACT_KIND="aar"
        return 0
      fi
    done
    die "requested --aar for vpqn ${VERSION}, but no .aar artifact found in SHA256SUMS" 2
  fi

  # Priority 1: exact platform-specific tarball if listed in SHA256SUMS
  p1="${PRODUCT}-${VERSION}-${TARGET_TRIPLE}.tar.gz"
  if sums_has_file "$sums_file" "$p1"; then
    ARTIFACT_NAME="$p1"
    ARTIFACT_KIND="tarball"
    return 0
  fi

  # Priority 2: deterministic universal release artifacts listed in SHA256SUMS
  case "$PRODUCT" in
    augmem)
      # From v0.3.1 every release ships the native engine per platform; the Python source archive has no engine,
      # so falling back to it would print INSTALL_OK for an install that cannot run. Refuse instead.
      if augmem_contract_version "$VERSION"; then
        die "no native ${TARGET_TRIPLE} engine for augmem ${VERSION} in ${BASE_URL}/augmem/${VERSION}/SHA256SUMS: this release does not publish one for your platform, so nothing was installed (see https://github.com/augmentation-ai/augmem/releases/tag/${VERSION})" 2
      fi
      for cand in "augmem-${ver_plain}.tar.gz" "augmem-${VERSION}.tar.gz"; do
        if sums_has_file "$sums_file" "$cand"; then
          ARTIFACT_NAME="$cand"
          ARTIFACT_KIND="tarball"
          return 0
        fi
      done
      ;;
    vpqn)
      for cand in "vpqn-${VERSION}.aar" "vpqn-${ver_plain}.aar"; do
        if sums_has_file "$sums_file" "$cand"; then
          die "no native ${TARGET_TRIPLE} tarball for vpqn ${VERSION} in ${BASE_URL}/vpqn/${VERSION}/SHA256SUMS (only Android ${cand} is hosted there); download Linux/macOS/Windows binaries from https://github.com/augmentation-ai/VPQN/releases/tag/${VERSION} or pass --aar for Android" 2
        fi
      done
      ;;
    augnet)
      for cand in "augnet-cleanroom-${VERSION}-apache-2.0.tar.gz" "augnet-cleanroom-${VERSION}-mit.tar.gz" "augnet-${VERSION}.tar.gz"; do
        if sums_has_file "$sums_file" "$cand"; then
          ARTIFACT_NAME="$cand"
          ARTIFACT_KIND="tarball"
          return 0
        fi
      done
      ;;
    opencancer)
      for cand in "opencancer-mit-${VERSION}.tar.gz" "opencancer-${VERSION}.tar.gz"; do
        if sums_has_file "$sums_file" "$cand"; then
          ARTIFACT_NAME="$cand"
          ARTIFACT_KIND="tarball"
          return 0
        fi
      done
      ;;
    augshell)
      for cand in "augshell-${VERSION}.tar.gz" "augshell-${ver_plain}.tar.gz"; do
        if sums_has_file "$sums_file" "$cand"; then
          ARTIFACT_NAME="$cand"
          ARTIFACT_KIND="tarball"
          return 0
        fi
      done
      ;;
  esac

  die "no supported artifact for ${PRODUCT} ${VERSION} (${TARGET_TRIPLE}) found in SHA256SUMS" 2
}

resolve_extract_root() {
  stage_root="$1"
  entries_file="${TMP_WORK}/top_entries.list"
  find "$stage_root" -mindepth 1 -maxdepth 1 ! -name '.*' > "$entries_file"
  count="$(wc -l < "$entries_file" | tr -d '[:space:]')"
  if [ "$count" -eq 1 ]; then
    sole="$(cat -- "$entries_file")"
    if [ -d "$sole" ] && [ ! -L "$sole" ]; then
      printf '%s\n' "$sole"
      return 0
    fi
  fi
  printf '%s\n' "$stage_root"
}

copy_tree_safe() {
  src_dir="$1"
  dst_dir="$2"
  check_no_symlink_chain "$dst_dir"
  mkdir -p -- "$dst_dir"
  chmod 0755 -- "$dst_dir"

  if [ -n "$(find "$src_dir" -type l | head -n 1)" ]; then
    die "symlink refused inside extracted source tree: $src_dir" 2
  fi

  dirs_list="${TMP_WORK}/copy_dirs.list"
  files_list="${TMP_WORK}/copy_files.list"
  (cd -- "$src_dir" && find . -mindepth 1 -type d | LC_ALL=C sort) > "$dirs_list"
  (cd -- "$src_dir" && find . -mindepth 1 -type f | LC_ALL=C sort) > "$files_list"

  while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    rel="${rel#./}"
    target_d="${dst_dir}/${rel}"
    check_no_symlink_chain "$target_d"
    mkdir -p -- "$target_d"
    chmod 0755 -- "$target_d"
  done < "$dirs_list"

  while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    rel="${rel#./}"
    src_f="${src_dir}/${rel}"
    target_f="${dst_dir}/${rel}"
    check_no_symlink_chain "$target_f"
    if [ -x "$src_f" ]; then
      install -m 0755 -- "$src_f" "$target_f"
    else
      install -m 0644 -- "$src_f" "$target_f"
    fi
  done < "$files_list"
}

install_augmem_sdk_launcher() {
  launcher="${BIN_DIR}/augmem-sdk"
  check_no_symlink_chain "$launcher"
  cat <<'EOF' > "${TMP_WORK}/augmem-sdk"
#!/bin/sh
set -eu
BIN_SELF="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)"
SHARE_SRC="$(dirname -- "$BIN_SELF")/share/augmem/src"
PYTHONPATH="${SHARE_SRC}${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONPATH
case "${1:-}" in
  --version|-V)
    exec python3 -c 'import augmem; print("augmem " + augmem.__version__)'
    ;;
  --help|-h|"")
    exec python3 -c 'import augmem; print("augmem Python SDK " + augmem.__version__ + " (" + augmem.__file__ + ")")'
    ;;
  *)
    if command -v augmem-engine >/dev/null 2>&1; then exec augmem-engine "$@"; fi
    printf '%s\n' "augmem-sdk: this is the Python SDK and has no CLI. The 'augmem' CLI is the native" \
      "engine from the platform release archive (see https://augmentationai.com/download/)." >&2
    exit 64
    ;;
esac
EOF
  install -m 0755 -- "${TMP_WORK}/augmem-sdk" "$launcher"
  INSTALLED_BINS=$((INSTALLED_BINS + 1))
}

install_opencancer_daemon_launcher() {
  launcher="${BIN_DIR}/opencancer-daemon"
  check_no_symlink_chain "$launcher"
  cat <<'EOF' > "${TMP_WORK}/opencancer-daemon"
#!/bin/sh
set -eu
BIN_SELF="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)"
SHARE_DIR="$(dirname -- "$BIN_SELF")/share/opencancer"
PYTHONPATH="${SHARE_DIR}${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONPATH
exec python3 "${SHARE_DIR}/scripts/opencancer_daemon.py" "$@"
EOF
  install -m 0755 -- "${TMP_WORK}/opencancer-daemon" "$launcher"
  INSTALLED_BINS=$((INSTALLED_BINS + 1))
}

# True for augmem versions >= 0.3.1 (the releases that ship the native engine + scripts/ contract). Older releases,
# e.g. v0.3.0, keep the original install path. Numeric compare only; a -rc suffix is ignored.
augmem_contract_version() {
  v="${1#v}"; case "$v" in *.*.*) ;; *) return 1 ;; esac
  maj="${v%%.*}"; r="${v#*.}"; min="${r%%.*}"; r="${r#*.}"; pat="${r%%[!0-9]*}"
  case "${maj}${min}${pat}" in ""|*[!0-9]*) return 1 ;; esac
  [ -n "$pat" ] || return 1
  [ "$maj" -gt 0 ] || [ "$min" -gt 3 ] || { [ "$min" -eq 3 ] && [ "$pat" -ge 1 ]; }
}

# ---- augmem native engine install (v0.3.1+). Block text is from the reviewed 0.3.1 kit installer cf9871cc
# (augmem arm only). Used ONLY for an augmem native archive of release >= 0.3.1; every other
# product, artifact kind and older release keeps the original install path below. Builds and verifies a private
# tree, then publishes it with an atomic exchange (two renames where the filesystem has none), so a failure leaves the previous install untouched.
install_augmem_native() {
  umask 022
  trap 'exit 143' HUP INT TERM
PYTHON=${AUG_INSTALL_PYTHON:-python3}
if [ -z "${AUG_INSTALL_PYTHON:-}" ] && [ -n "${VIRTUAL_ENV:-}" ] && [ -x "$VIRTUAL_ENV/bin/python" ]; then
  PYTHON="$VIRTUAL_ENV/bin/python"
fi
command -v "$PYTHON" >/dev/null 2>&1 || die "python3 is required to verify and publish this release" 2
PARENT="$PREFIX/share"
BIN_DIR="$PREFIX/bin"
mkdir -p -- "$PARENT" "$BIN_DIR"
check_no_symlink_chain "$PARENT"
check_no_symlink_chain "$BIN_DIR"
TXN_DIR=$(mktemp -d "$PARENT/.${PRODUCT}.install.XXXXXXXX")
SHARE_DIR="$TXN_DIR/payload"
mkdir -- "$SHARE_DIR"
LAUNCHERS="$TMP_WORK/launchers"
: > "$LAUNCHERS"
OUTCOME=INSTALL_OK

require_file() {
  [ -s "$1" ] && [ -f "$1" ] && [ ! -L "$1" ] || die "missing required payload: $1" 2
}
  mkdir -- "$TMP_WORK/extract"
  tar -xzf "$ARCHIVE_LOCAL" -C "$TMP_WORK/extract"
  SRC_ROOT=$(resolve_extract_root "$TMP_WORK/extract")
      for required in augmem scripts/fetch-models.sh examples/quickstart.py; do require_file "$SRC_ROOT/$required"; done
      mkdir -- "$SHARE_DIR/bin"
      install -m 0755 -- "$SRC_ROOT/augmem" "$SHARE_DIR/bin/augmem"
      reported=$("$SHARE_DIR/bin/augmem" --version) || die "augmem --version failed on $TARGET_TRIPLE" 2
      [ "$reported" = "augmem ${VERSION#v}" ] || die "wrong native version: $reported" 2
      copy_tree_safe "$SRC_ROOT/scripts" "$SHARE_DIR/scripts"
      copy_tree_safe "$SRC_ROOT/examples" "$SHARE_DIR/examples"
      chmod 0755 -- "$SHARE_DIR/scripts/fetch-models.sh"
      wheel="augmem-${VERSION#v}-py3-none-any.whl"
      sums_has_file "$SUMS_LOCAL" "$wheel" || die "release is missing the SDK wheel: $wheel" 2
      obtain_artifact "$wheel" "$TMP_WORK/$wheel"
      verify_sha256sums "$SUMS_LOCAL" "$TMP_WORK/$wheel"
      "$PYTHON" -I - "$TMP_WORK/$wheel" "$SHARE_DIR/python" "${VERSION#v}" <<'PY'
import base64, csv, hashlib, io, os, re, stat, sys, unicodedata, zipfile
# Install a pure wheel with the standard library only (no pip): every member is checked before anything is written.
wheel, target, ver = sys.argv[1:4]
MAX_FILES, MAX_BYTES = 256, 64 * 1024 * 1024
dist = f"augmem-{ver}.dist-info"
tops = ("augmem", dist)
def fail(msg):
    raise SystemExit(f"wheel refused: {msg}")
if not re.fullmatch(r"[0-9]+(\.[0-9]+){1,3}", ver):
    fail("bad version")
def fold(n):
    # names that map to one file on a case-insensitive or normalising filesystem (macOS)
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", n.rstrip("/")).casefold())
try:
    with zipfile.ZipFile(wheel) as z:
        infos = z.infolist()
        if not infos or len(infos) > MAX_FILES:
            fail("member count")
        seen, folded, files, total = set(), {}, [], 0
        for i in infos:
            n = i.filename
            if n in seen:
                fail(f"duplicate member {n!r}")
            seen.add(n)
            key = fold(n)
            if key in folded:
                fail(f"names that differ only by case or Unicode form: {folded[key]!r} and {n!r}")
            folded[key] = n
            if "\\" in n or n.startswith("/") or ":" in n or "\x00" in n:
                fail(f"unsafe name {n!r}")
            parts = n.rstrip("/").split("/")
            if any(p in ("", ".", "..") for p in parts) or parts[0] not in tops:
                fail(f"unexpected path {n!r}")
            mode = i.external_attr >> 16
            if stat.S_ISLNK(mode) or (mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))):
                fail(f"not a regular file {n!r}")
            if n.endswith("/"):
                continue
            total += i.file_size
            if total > MAX_BYTES:
                fail("size")
            files.append(i)
        spell = {}  # every directory a member sits in, explicit or implied: two spellings of one folded name would merge on macOS
        for i in infos:
            parts = i.filename.rstrip("/").split("/")
            for k in range(1, len(parts) + (1 if i.filename.endswith("/") else 0)):
                p = "/".join(parts[:k])
                if spell.setdefault(fold(p), p) != p:
                    fail(f"directories that differ only by case or Unicode form: {spell[fold(p)]!r} and {p!r}")
        dirs = set(spell)
        for i in files:
            if fold(i.filename) in dirs:
                fail(f"{i.filename!r} is both a file and a directory")
        names = {i.filename for i in files}
        rec_name = f"{dist}/RECORD"
        if rec_name not in names or f"{dist}/WHEEL" not in names or f"{dist}/METADATA" not in names:
            fail("missing dist-info files")
        if "Root-Is-Purelib: true" not in z.read(f"{dist}/WHEEL").decode("utf-8").splitlines():
            fail("not a pure wheel")
        record = {}
        for row in csv.reader(io.StringIO(z.read(rec_name).decode("utf-8"))):
            if not row:
                continue
            if len(row) != 3 or row[0] in record:
                fail("RECORD row")
            record[row[0]] = row
        if set(record) != names:
            fail("RECORD does not list exactly the wheel's files")
        data = {}
        for i in files:
            b = z.read(i)
            if len(b) != i.file_size:
                fail(f"size of {i.filename!r}")
            if i.filename != rec_name:
                _, h, size = record[i.filename]
                want = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b"=").decode()
                if h != want or size != str(len(b)):
                    fail(f"RECORD hash mismatch for {i.filename!r}")
            data[i.filename] = b
except Exception as e:  # a damaged, encrypted or odd zip is refused with a clean message, never a traceback (SystemExit from fail() passes through)
    fail(f"unreadable member or wheel ({type(e).__name__})")
os.mkdir(target, 0o755)
fd_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
for n in sorted(data):
    path = os.path.join(target, *n.split("/"))
    os.makedirs(os.path.dirname(path), 0o755, exist_ok=True)
    fd = os.open(path, fd_flags, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data[n])
print(f"WHEEL_INSTALLED files={len(data)}")
PY
      "$PYTHON" -I - "$SHARE_DIR/python" "${VERSION#v}" <<'PY'
import importlib.metadata, pathlib, sys
root = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root))
import augmem
if root not in pathlib.Path(augmem.__file__).resolve().parents or importlib.metadata.version("augmem") != sys.argv[2]:
    raise SystemExit("installed wheel did not provide the requested augmem version")
PY
      # The launcher works both through prefix/bin and directly in the payload.
      cat > "$SHARE_DIR/bin/augmem-python" <<'LAUNCH'
#!/bin/sh
set -eu
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
if [ -d "$base/../share/augmem/python" ]; then root="$base/../share/augmem"; else root="$base/.."; fi
export PYTHONPATH="$root/python${PYTHONPATH:+:$PYTHONPATH}"
: "${AUGMEM_BIN:=$root/bin/augmem}"
: "${AUGMEM_MODELS:=$root/models}"
export AUGMEM_BIN AUGMEM_MODELS
exec "${AUG_INSTALL_PYTHON:-python3}" "$@"
LAUNCH
      chmod 0755 -- "$SHARE_DIR/bin/augmem-python"
      printf '%s\n' augmem augmem-python > "$LAUNCHERS"
      if sums_has_file "$SUMS_LOCAL" augmem-basic-v1.safetensors; then
        obtain_artifact augmem-basic-v1.safetensors "$TMP_WORK/augmem-basic-v1.safetensors"
        verify_sha256sums "$SUMS_LOCAL" "$TMP_WORK/augmem-basic-v1.safetensors"
        install -m 0644 -- "$TMP_WORK/augmem-basic-v1.safetensors" "$SHARE_DIR/augmem-basic-v1.safetensors"
      fi
  if [ -f "$SRC_ROOT/LICENSE" ]; then install -m 0644 -- "$SRC_ROOT/LICENSE" "$SHARE_DIR/LICENSE"; fi
  if [ ! -s "$SHARE_DIR/LICENSE" ]; then
    obtain_artifact LICENSE "$TMP_WORK/LICENSE"
    verify_sha256sums "$SUMS_LOCAL" "$TMP_WORK/LICENSE"
    install -m 0644 -- "$TMP_WORK/LICENSE" "$SHARE_DIR/LICENSE"
  fi
  require_file "$SHARE_DIR/LICENSE"

"$PYTHON" -I - "$PREFIX" "$PRODUCT" "$SHARE_DIR" "$LAUNCHERS" <<'PY'
import ctypes, errno, fcntl, os, re, shutil, stat, sys, tempfile
from pathlib import Path
prefix, product, stage, names = sys.argv[1:]
parent = Path(prefix)/"share"
dest = parent/product
stage = Path(stage)
bin_dir = Path(prefix)/"bin"
names = Path(names).read_text().splitlines()
# errno values that mean "this kernel or filesystem has no atomic swap" (nothing was changed). Anything else is a real failure.
NO_SWAP = {errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP}
def exchange(a, b):
    """Atomically swap two directories. True = swapped. False = no atomic swap here (old glibc without renameat2, overlayfs, NFS, WSL,
    old kernels), nothing changed, the caller uses two renames. Any other failure raises."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except OSError:
        return False
    if sys.platform == "darwin":
        fn = getattr(libc, "renamex_np", None)
        call = lambda: fn(os.fsencode(a), os.fsencode(b), 2)
    elif sys.platform.startswith("linux"):
        fn = getattr(libc, "renameat2", None)
        call = lambda: fn(-100, os.fsencode(a), -100, os.fsencode(b), 2)
    else:
        fn = None
    if fn is None:
        return False
    ctypes.set_errno(0)
    if call() == 0:
        return True
    err = ctypes.get_errno()
    if err in NO_SWAP:
        return False
    raise OSError(err, "atomic directory exchange failed")
def prune_previous(keep):
    """After a good upgrade keep only the newest previous install (`keep`, for a manual rollback) and remove older ones. Only real
    directories with the exact name this installer makes and owned by us; never a link, never anything else. Never fails the install."""
    pat = re.compile(r"\." + re.escape(product) + r"\.previous-[A-Za-z0-9_]{8}\Z")
    for entry in sorted(os.listdir(parent)):
        old = parent/entry
        if not pat.match(entry) or old == keep:
            continue
        try:
            st = os.lstat(old)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
                continue
            shutil.rmtree(old)
        except OSError as e:
            print(f"augmem installer: could not remove an older previous install {old}: {e}", file=sys.stderr)
# Serialize publication across installers. Verification ran against the private stage.
lock = os.open(parent, os.O_RDONLY)
fcntl.flock(lock, fcntl.LOCK_EX)
if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
    raise SystemExit("product target must be a real directory")
had_old = dest.exists()
os.chmod(stage, stat.S_IMODE(dest.stat().st_mode) if had_old else 0o755)
with tempfile.TemporaryDirectory(prefix=".install-links-", dir=bin_dir) as work:
    work = Path(work)
    to_install = []
    for name in names:
        public = bin_dir/name
        relative = f"../share/{product}/bin/{name}"
        if public.is_symlink():
            if os.readlink(public) == relative:
                continue
            raise SystemExit(f"unmanaged launcher symlink: {public}")
        if public.exists():
            if not public.is_file():
                raise SystemExit(f"launcher is not a regular file: {public}")
            os.link(public, work/(name+".old"))
        (work/name).symlink_to(relative)
        to_install.append(name)
    saved = Path(tempfile.mkdtemp(prefix=f".{product}.previous-", dir=parent)) if had_old else None
    mode = None
    done = []
    try:
        if not had_old:
            os.rename(stage, dest)
            mode = "fresh"
        elif exchange(stage, dest):
            mode = "exchange"
        else:
            # No atomic swap on this system. Two renames under the lock: the old install moves into `saved` (an empty directory we
            # just made, which a rename may replace), then the new one moves in. If the second rename fails the first is undone.
            # A crash between them leaves the old install intact in `saved`, never a half-written product directory.
            os.rename(dest, saved)
            try:
                os.rename(stage, dest)
            except BaseException:
                os.rename(saved, dest)
                saved = None
                raise
            mode = "rename"
        for name in to_install:
            os.replace(work/name, bin_dir/name)
            done.append(name)
        if mode == "exchange":
            os.replace(stage, saved)
    except BaseException:
        for name in reversed(done):
            old = work/(name+".old")
            if old.exists(): os.replace(old, bin_dir/name)
            else: (bin_dir/name).unlink()
        if mode == "exchange":
            try: undone = exchange(stage, dest)
            except OSError: undone = False
            if not undone:
                # the new install is in dest and the previous one is in stage, which the cleanup at exit removes: move it to `saved`
                try: os.replace(stage, saved)
                except OSError: raise SystemExit("could not undo the directory exchange and could not keep the previous install; the new install is in " + str(dest))
                raise SystemExit("could not undo the directory exchange; the new install is in " + str(dest) + " and the previous install is in " + str(saved))
        elif mode == "rename":
            os.rename(dest, stage)
            os.rename(saved, dest)
            saved = None
        elif mode == "fresh":
            os.rename(dest, stage)
        if saved is not None:
            try: saved.rmdir()
            except OSError: pass
        raise
    if saved is not None:
        prune_previous(saved)
os.close(lock)
PY
printf '%s product=%s version=%s license=%s platform=%s prefix=%s artifact=%s\n' "$OUTCOME" "$PRODUCT" "$VERSION" "$LICENSE_SPDX" "$PLATFORM_TAG" "$PREFIX" "$ARTIFACT_NAME"
if [ "$PRODUCT" = augmem ]; then
  models=${AUGMEM_MODELS:-$PREFIX/share/augmem/models}/nomic-embed-text-v1.5
  if [ ! -s "${AUGMEM_MODEL_PATH:-$models/model.safetensors}" ] || [ ! -s "${AUGMEM_TOKENIZER_PATH:-$models/tokenizer.json}" ]; then
    printf 'Nomic encoder weights require a separate verified download: %s/share/augmem/scripts/fetch-models.sh\n' "$PREFIX"
  fi
  printf 'Run the SDK example with %s/bin/augmem-python %s/share/augmem/examples/quickstart.py\n' "$PREFIX" "$PREFIX"
fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --product)
      [ $# -ge 2 ] || die "--product requires an argument" 2
      PRODUCT="$2"
      PRODUCT_SET=1
      shift 2
      ;;
    --version)
      [ $# -ge 2 ] || die "--version requires an argument" 2
      VERSION="$2"
      shift 2
      ;;
    --prefix)
      [ $# -ge 2 ] || die "--prefix requires an argument" 2
      PREFIX="$2"
      shift 2
      ;;
    --base-url)
      [ $# -ge 2 ] || die "--base-url requires an argument" 2
      BASE_URL="${2%/}"
      shift 2
      ;;
    --local-dir)
      [ $# -ge 2 ] || die "--local-dir requires an argument" 2
      LOCAL_DIR="$2"
      shift 2
      ;;
    --aar|--android)
      ALLOW_AAR=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    augmem|vpqn|augnet|opencancer|augshell)
      [ "$PRODUCT_SET" -eq 0 ] || die "product specified more than once: $1" 2
      PRODUCT="$1"
      PRODUCT_SET=1
      shift
      ;;
    *)
      die "unknown option: $1" 2
      ;;
  esac
done

[ "$ALLOW_AAR" -eq 0 ] || [ "$PRODUCT" = "vpqn" ] || die "--aar is only valid with --product vpqn" 2
LICENSE_SPDX="$(default_license_for "$PRODUCT")" || die "unknown product: $PRODUCT (expected augmem|vpqn|augnet|opencancer|augshell)" 2
if [ -z "$VERSION" ]; then
  VERSION="$(default_version_for "$PRODUCT")"
fi
validate_version "$VERSION"
require_https_url "$BASE_URL"
detect_platform

if [ -z "$PREFIX" ]; then
  [ -n "${HOME:-}" ] || die "HOME is unset and --prefix was not provided" 2
  PREFIX="${HOME}/.local"
fi
check_no_symlink_chain "$PREFIX"
PREFIX="$(strip_trailing_slashes "$PREFIX")"
check_no_symlink_chain "${PREFIX}/bin"
check_no_symlink_chain "${PREFIX}/share"
check_no_symlink_chain "${PREFIX}/share/${PRODUCT}"

if [ -n "$LOCAL_DIR" ]; then
  check_no_symlink_chain "$LOCAL_DIR"
  LOCAL_DIR="$(strip_trailing_slashes "$LOCAL_DIR")"
fi

TMP_BASE="${TMPDIR:-/tmp}"
if [ ! -d "$TMP_BASE" ] || [ -L "$TMP_BASE" ]; then
  TMP_BASE="/tmp"
fi
TMP_WORK="$(mktemp -d "${TMP_BASE%/}/aug-install.XXXXXX")"
chmod 0700 -- "$TMP_WORK"
TXN_DIR=""
cleanup() {
  if [ -n "$TXN_DIR" ]; then rm -rf -- "$TXN_DIR"; fi
  if [ -n "${TMP_WORK:-}" ]; then
    rm -rf -- "$TMP_WORK"
  fi
}
trap cleanup EXIT

SUMS_URL="${BASE_URL}/${PRODUCT}/${VERSION}/SHA256SUMS"
SUMS_LOCAL="${TMP_WORK}/SHA256SUMS"

# Always fetch/read SHA256SUMS FIRST (even in --dry-run) so artifact resolution is live-verified.
if [ -n "$LOCAL_DIR" ]; then
  [ -d "$LOCAL_DIR" ] || die "local-dir not found: $LOCAL_DIR" 2
  check_no_symlink_chain "${LOCAL_DIR}/SHA256SUMS"
  [ -f "${LOCAL_DIR}/SHA256SUMS" ] || die "missing local SHA256SUMS: ${LOCAL_DIR}/SHA256SUMS" 2
  cp -- "${LOCAL_DIR}/SHA256SUMS" "$SUMS_LOCAL"
else
  fetch_https "$SUMS_URL" "$SUMS_LOCAL"
fi
[ -s "$SUMS_LOCAL" ] || die "empty SHA256SUMS file" 2

resolve_primary_artifact "$SUMS_LOCAL"
ARCHIVE_URL="${BASE_URL}/${PRODUCT}/${VERSION}/${ARTIFACT_NAME}"

if [ "$DRY_RUN" -eq 1 ] && [ -z "$LOCAL_DIR" ]; then
  printf 'DRY_RUN_OK product=%s version=%s license=%s platform=%s prefix=%s archive_url=%s sums_url=%s kind=%s\n' \
    "$PRODUCT" "$VERSION" "$LICENSE_SPDX" "$PLATFORM_TAG" "$PREFIX" "$ARCHIVE_URL" "$SUMS_URL" "$ARTIFACT_KIND"
  exit 0
fi

ARCHIVE_LOCAL="${TMP_WORK}/${ARTIFACT_NAME}"
obtain_artifact "$ARTIFACT_NAME" "$ARCHIVE_LOCAL"
verify_sha256sums "$SUMS_LOCAL" "$ARCHIVE_LOCAL"

if [ "$ARTIFACT_KIND" = "tarball" ]; then
  verify_tar_entries_safe "$ARCHIVE_LOCAL"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  printf 'DRY_RUN_LOCAL_VERIFIED product=%s version=%s license=%s platform=%s prefix=%s archive=%s kind=%s\n' \
    "$PRODUCT" "$VERSION" "$LICENSE_SPDX" "$PLATFORM_TAG" "$PREFIX" "$ARTIFACT_NAME" "$ARTIFACT_KIND"
  exit 0
fi

if [ "$PRODUCT" = augmem ] && augmem_contract_version "$VERSION" \
    && [ "$ARTIFACT_NAME" = "augmem-${VERSION}-${TARGET_TRIPLE}.tar.gz" ]; then
  install_augmem_native
  exit 0
fi

BIN_DIR="${PREFIX}/bin"
SHARE_DIR="${PREFIX}/share/${PRODUCT}"
umask 022
mkdir -p -- "$PREFIX" "$BIN_DIR" "${PREFIX}/share" "$SHARE_DIR"
chmod 0755 -- "$PREFIX" "$BIN_DIR" "${PREFIX}/share" "$SHARE_DIR"
check_no_symlink_chain "$BIN_DIR"
check_no_symlink_chain "$SHARE_DIR"

INSTALLED_BINS=0

if [ "$ARTIFACT_KIND" = "aar" ]; then
  # Android AAR (ZIP archive, never passed to tar) + SHA-256 verified LICENSE
  check_no_symlink_chain "${SHARE_DIR}/${ARTIFACT_NAME}"
  install -m 0644 -- "$ARCHIVE_LOCAL" "${SHARE_DIR}/${ARTIFACT_NAME}"
  if sums_has_file "$SUMS_LOCAL" "LICENSE"; then
    obtain_artifact "LICENSE" "${TMP_WORK}/LICENSE"
    verify_sha256sums "$SUMS_LOCAL" "${TMP_WORK}/LICENSE"
    check_no_symlink_chain "${SHARE_DIR}/LICENSE"
    install -m 0644 -- "${TMP_WORK}/LICENSE" "${SHARE_DIR}/LICENSE"
  else
    die "LICENSE missing from SHA256SUMS for ${PRODUCT}" 2
  fi
else
  STAGE_DIR="${TMP_WORK}/extract"
  mkdir -p -- "$STAGE_DIR"
  tar -xzf "$ARCHIVE_LOCAL" -C "$STAGE_DIR"
  SRC_ROOT="$(resolve_extract_root "$STAGE_DIR")"

  # Install any compiled native binaries bundled in the tarball (non-.sh, non-.py)
  BIN_LIST="${TMP_WORK}/bins.list"
  find "$SRC_ROOT" -maxdepth 3 -type f -perm -u+x ! -name '*.sh' ! -name '*.py' | LC_ALL=C sort > "$BIN_LIST"
  while IFS= read -r bin_file; do
    [ -n "$bin_file" ] || continue
    base_bin="$(basename -- "$bin_file")"
    check_no_symlink_chain "${BIN_DIR}/${base_bin}"
    install -m 0755 -- "$bin_file" "${BIN_DIR}/${base_bin}"
    INSTALLED_BINS=$((INSTALLED_BINS + 1))
  done < "$BIN_LIST"

  case "$PRODUCT" in
    augmem)
      for doc_name in LICENSE README.md pyproject.toml; do
        if [ -f "${SRC_ROOT}/${doc_name}" ] && [ ! -L "${SRC_ROOT}/${doc_name}" ]; then
          check_no_symlink_chain "${SHARE_DIR}/${doc_name}"
          install -m 0644 -- "${SRC_ROOT}/${doc_name}" "${SHARE_DIR}/${doc_name}"
        fi
      done
      if [ -d "${SRC_ROOT}/src/augmem" ] && [ ! -L "${SRC_ROOT}/src/augmem" ]; then
        check_no_symlink_chain "${SHARE_DIR}/src"
        mkdir -p -- "${SHARE_DIR}/src"
        chmod 0755 -- "${SHARE_DIR}/src"
        copy_tree_safe "${SRC_ROOT}/src/augmem" "${SHARE_DIR}/src/augmem"
      fi
      ver_plain="${VERSION#v}"
      for extra in "augmem-${ver_plain}-py3-none-any.whl" "augmem-basic-v1.safetensors"; do
        if sums_has_file "$SUMS_LOCAL" "$extra"; then
          obtain_artifact "$extra" "${TMP_WORK}/${extra}"
          verify_sha256sums "$SUMS_LOCAL" "${TMP_WORK}/${extra}"
          check_no_symlink_chain "${SHARE_DIR}/${extra}"
          install -m 0644 -- "${TMP_WORK}/${extra}" "${SHARE_DIR}/${extra}"
        fi
      done
      if [ "$INSTALLED_BINS" -eq 0 ] && [ -d "${SHARE_DIR}/src/augmem" ]; then
        install_augmem_sdk_launcher
      fi
      ;;
    opencancer)
      for doc_name in LICENSE README.md pyproject.toml; do
        if [ -f "${SRC_ROOT}/${doc_name}" ] && [ ! -L "${SRC_ROOT}/${doc_name}" ]; then
          check_no_symlink_chain "${SHARE_DIR}/${doc_name}"
          install -m 0644 -- "${SRC_ROOT}/${doc_name}" "${SHARE_DIR}/${doc_name}"
        fi
      done
      if [ -d "${SRC_ROOT}/cancer_engine" ] && [ ! -L "${SRC_ROOT}/cancer_engine" ]; then
        copy_tree_safe "${SRC_ROOT}/cancer_engine" "${SHARE_DIR}/cancer_engine"
      fi
      if [ -d "${SRC_ROOT}/scripts" ] && [ ! -L "${SRC_ROOT}/scripts" ]; then
        copy_tree_safe "${SRC_ROOT}/scripts" "${SHARE_DIR}/scripts"
      fi
      if [ -f "${SHARE_DIR}/scripts/opencancer_daemon.py" ]; then
        install_opencancer_daemon_launcher
      fi
      ;;
    augnet|augshell)
      copy_tree_safe "$SRC_ROOT" "$SHARE_DIR"
      ;;
  esac

  # Ensure LICENSE is always installed and non-empty (fetch verified sibling if absent in tarball)
  if [ ! -s "${SHARE_DIR}/LICENSE" ] && sums_has_file "$SUMS_LOCAL" "LICENSE"; then
    obtain_artifact "LICENSE" "${TMP_WORK}/LICENSE"
    verify_sha256sums "$SUMS_LOCAL" "${TMP_WORK}/LICENSE"
    check_no_symlink_chain "${SHARE_DIR}/LICENSE"
    install -m 0644 -- "${TMP_WORK}/LICENSE" "${SHARE_DIR}/LICENSE"
  fi
fi

[ -s "${SHARE_DIR}/LICENSE" ] || die "missing non-empty LICENSE after install: ${SHARE_DIR}/LICENSE" 2

printf 'INSTALL_OK product=%s version=%s license=%s platform=%s prefix=%s artifact=%s bins=%d\n' \
  "$PRODUCT" "$VERSION" "$LICENSE_SPDX" "$PLATFORM_TAG" "$PREFIX" "$ARTIFACT_NAME" "$INSTALLED_BINS"
