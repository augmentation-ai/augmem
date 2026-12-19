#!/bin/sh
# Non-root container entrypoint for augmem MCP stdio server.
# Never runs augmem as uid 0; validates store directory/store.mdbx permissions before exec.
set -eu

if [ "$(id -u)" -eq 0 ]; then
  echo "augmem: refusing to run server as root (uid 0); use non-root uid 10001 or --user \"\$(id -u):\$(id -g)\"." >&2
  exit 1
fi

BIN="${AUGMEM_BIN:-/usr/local/bin/augmem}"
if [ ! -x "$BIN" ]; then
  echo "augmem: engine binary is missing or not executable: $BIN" >&2
  exit 1
fi

if [ "$#" -eq 1 ]; then
  case "$1" in
    --version|-V)
      exec "$BIN" "$1"
      ;;
  esac
fi

# Honor --help / -h anywhere before -- (matching augmem CLI behavior without requiring /data write access).
stop_opts=0
store_path="${AUGMEM_STORE:-/data/memory.store}"
expect_store_val=0
for arg in "$@"; do
  if [ "$stop_opts" -eq 0 ]; then
    case "$arg" in
      --) stop_opts=1; continue ;;
      --help|-h)
        if [ "$expect_store_val" -eq 0 ]; then
          exec "$BIN" "$@"
        fi
        ;;
    esac
  fi
  if [ "$expect_store_val" -eq 1 ]; then
    store_path="$arg"
    expect_store_val=0
    continue
  fi
  if [ "$stop_opts" -eq 0 ]; then
    case "$arg" in
      --store) expect_store_val=1 ;;
      --store=*) store_path="${arg#--store=}" ;;
    esac
  fi
done

if [ "$expect_store_val" -eq 1 ]; then
  echo "augmem: --store requires a path argument" >&2
  exit 2
fi

if [ -z "$store_path" ]; then
  echo "augmem: --store path cannot be empty" >&2
  exit 2
fi

resolve_image_tag() {
  ver_out=$("$BIN" --version 2>/dev/null || true)
  ver_line=${ver_out%%
*}
  tok=${ver_line##* }
  case "$tok" in
    [0-9]*.[0-9]*|v[0-9]*.[0-9]*)
      printf '%s\n' "${tok#v}"
      return 0
      ;;
  esac
  printf 'latest\n'
}

fail_unwritable() {
  uid_gid="$(id -u):$(id -g)"
  img_tag=$(resolve_image_tag)
  img_ref="ghcr.io/augmentation-ai/augmem:${img_tag}"
  owner_info=$(ls -ld -- "$1" 2>/dev/null || printf '%s (missing or dangling)' "$1")
  cat >&2 <<EOF
augmem: store location is not writable/searchable for container uid:gid ${uid_gid}: $store_path ($2)
augmem: checked path: $owner_info
augmem: persistent Docker storage options (server never runs as root):
augmem:   1. Named volume (recommended): docker run -i --rm --mount type=volume,src=augmem-data,dst=/data $img_ref --store /data/memory.store
augmem:   2. Host bind mount matching host UID: docker run -i --rm --user "\$(id -u):\$(id -g)" --mount "type=bind,src=\$HOME/.augmem,dst=/data" $img_ref --store /data/memory.store
augmem:      (or create a dedicated 0700 host dir owned by 10001:10001: chown -R 10001:10001 /path/to/dir)
EOF
  exit 1
}

can_probe_dir_write() {
  (
    umask 077
    p="$1/.augmem-probe.$$"
    : > "$p" 2>/dev/null && rm -f -- "$p" 2>/dev/null
  )
}

can_open_append() {
  (exec 3>>"$1") 2>/dev/null
}

# Reject dangling symlink directly at store_path ([ -e ] alone is false on dangling symlinks).
if [ -L "$store_path" ] && [ ! -e "$store_path" ]; then
  fail_unwritable "$store_path" "dangling symlink"
fi

store_dir=$(dirname -- "$store_path")
check_dir="$store_dir"
while [ ! -e "$check_dir" ] && [ ! -L "$check_dir" ] && [ "$check_dir" != "/" ] && [ "$check_dir" != "." ]; do
  next_dir=$(dirname -- "$check_dir")
  [ "$next_dir" = "$check_dir" ] && break
  check_dir="$next_dir"
done

if [ -L "$check_dir" ] && [ ! -e "$check_dir" ]; then
  fail_unwritable "$check_dir" "dangling parent symlink"
fi
if [ ! -d "$check_dir" ] || [ ! -w "$check_dir" ] || [ ! -x "$check_dir" ]; then
  fail_unwritable "$check_dir" "parent directory missing +wx search/write permission"
fi
if [ "$check_dir" = "$store_dir" ] && [ ! -e "$store_path" ]; then
  if ! can_probe_dir_write "$check_dir"; then
    fail_unwritable "$check_dir" "parent directory probe write failed (EACCES/EROFS)"
  fi
fi

if [ -e "$store_path" ]; then
  if [ -d "$store_path" ]; then
    if [ ! -r "$store_path" ] || [ ! -w "$store_path" ] || [ ! -x "$store_path" ] || ! can_probe_dir_write "$store_path"; then
      fail_unwritable "$store_path" "existing store directory requires +rwx"
    fi
    for db_name in store.mdbx store.lck data.mdb lock.mdb; do
      db_path="$store_path/$db_name"
      if [ -L "$db_path" ] && [ ! -e "$db_path" ]; then
        fail_unwritable "$db_path" "dangling store database symlink"
      fi
      if [ -e "$db_path" ]; then
        if [ ! -r "$db_path" ] || [ ! -w "$db_path" ] || ! can_open_append "$db_path"; then
          fail_unwritable "$db_path" "store database file not readable/writable (check recursive chown -R)"
        fi
      fi
    done
  else
    if [ ! -r "$store_path" ] || [ ! -w "$store_path" ] || ! can_open_append "$store_path"; then
      fail_unwritable "$store_path" "store file not readable/writable"
    fi
  fi
fi

if [ "${1:-}" = --mcp ]; then shift; fi
# Do not create a plaintext store before applying the supplied encryption options.
if [ ! -e "$store_path/store.mdbx" ] && [ ! -f "$store_path" ]; then
  "$BIN" seed-skills "$@" >&2
fi
exec "$BIN" --mcp "$@"
