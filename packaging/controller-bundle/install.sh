#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Install, reconfigure, update or remove Nex Controller from the signed Controller bundle.
#
#   sudo bash -c "$(curl -fsSL https://nexvirtualization.com/downloads/install-controller.sh)"
#
# The whole script is one function that runs on the last line, so a truncated download runs nothing.
# NEX_INSTALL_ROOT stages every path under another directory without root (for tests); NEX_DOWNLOADS_URL and
# NEX_UPDATES_URL replace the site addresses, like --downloads-url and --updates-url.
main() {
  set -euo pipefail
  umask 022

  local ROOT=${NEX_INSTALL_ROOT:-}
  local DOWNLOADS_URL=${NEX_DOWNLOADS_URL:-https://nexvirtualization.com/downloads}
  local UPDATES_URL=${NEX_UPDATES_URL:-https://nexvirtualization.com/updates}
  local UPDATES_SET=${NEX_UPDATES_URL:+1}
  local CHANNEL='' ADDRESS='' PORT='' TLS_CERT='' TLS_KEY='' PASSWORD_FILE=''
  local UNATTENDED=0 DRY=0 UNINSTALL=0 PURGE=0
  local OPT="$ROOT/opt/nex-controller" ETC="$ROOT/etc/nex-controller" DATA="$ROOT/var/lib/nex-controller"
  local UPDATE_STATE="$ROOT/var/lib/nex-controller-update" UNITS="$ROOT/etc/systemd/system"
  local CONSOLE="$ROOT/usr/local/bin/nex-controller"
  local SERVICE_USER=nex-controller
  local UNIT_FILES=(nex-controller.service nex-controller-update.path nex-controller-update.service)
  local PASSWORD='' TLS_MODE='' HAVE_DATA=0 INSTALLED=0 VERSION=''
  # Global, not local: the EXIT trap runs after main returns.
  WORK=''
  local PM='' PM_PACKAGE='' DISTRO='unknown'
  workdir() {
    [ -z "$ROOT" ] || mkdir -p "$ROOT/var/tmp"
    [ -n "$WORK" ] || WORK=$(mktemp -d "${TMPDIR:-$ROOT/var/tmp}/nex-controller-install.XXXXXX")
  }

  say() { printf '%s\n' "$*"; }
  die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
  warn() { printf 'Warning: %s\n' "$*" >&2; }
  staged() { [ -n "$ROOT" ]; }
  # Describes the command in a dry run, runs it otherwise.
  run() {
    if [ "$DRY" = 1 ]; then printf '[dry-run] %s\n' "$*"; else "$@"; fi
  }
  # put DEST MODE GROUP [OWNER]: atomically write stdin with final permissions and ownership.
  put() {
    local dest=$1 mode=$2 group=$3 owner=${4:-root} tmp
    if [ "$DRY" = 1 ]; then
      printf '[dry-run] write %s (mode %s, group %s)\n' "$dest" "$mode" "$group"
      cat >/dev/null
      return 0
    fi
    tmp=$(mktemp "$dest.XXXXXX")
    cat >"$tmp"
    chmod "$mode" "$tmp"
    staged || chown "$owner:$group" "$tmp"
    mv -f "$tmp" "$dest"
  }
  # inst SRC DEST MODE GROUP
  inst() {
    if staged; then run install -D -m "$3" "$1" "$2"; else run install -D -m "$3" -o root -g "$4" "$1" "$2"; fi
  }

  usage() {
    cat <<'EOF'
Usage: install.sh [options]

Installs Nex Controller from the signed bundle, or updates, reconfigures or removes an existing install.
Without options a terminal wizard asks for everything. Nothing is compiled here, and no firewall, network or other
host configuration is changed.

  --channel stable|dev          update channel (default stable)
  --address HOST                IP address or DNS name that hosts and browsers use to reach the Controller
  --port PORT                   HTTPS port, 1024-65535 (default 8443)
  --tls-cert FILE --tls-key FILE
                                use this certificate and key instead of generating a self-signed one
  --admin-password-file FILE    first administrator (user root) password; needed for a new install
  --unattended                  never prompt; on an installed machine apply the given options and restart
  --dry-run                     print every action and change nothing
  --uninstall [--purge]         remove the Controller; --purge also removes its data and configuration
  --downloads-url URL           site download address (default https://nexvirtualization.com/downloads)
  --updates-url URL             update server recorded for the Controller (default https://nexvirtualization.com/updates)
EOF
  }

  # Validation

  valid_port() { [[ $1 =~ ^[0-9]+$ ]] && [ "${#1}" -le 5 ] && [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]; }
  valid_address() {
    local a=$1 octet
    [ -n "$a" ] && [ "${#a}" -le 253 ] || return 1
    if [[ $a =~ ^[0-9.]+$ ]]; then
      [[ $a =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
      for octet in ${a//./ }; do [ $((10#$octet)) -le 255 ] || return 1; done
      return 0
    fi
    [[ $a =~ ^[0-9A-Fa-f]*(:[0-9A-Fa-f]*){2,7}$ ]] && return 0
    [[ $a =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
  }
  # Site addresses are https; plain http is accepted only to the local machine (a lab or test server).
  valid_url() {
    [[ $1 =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~%/+-]*)?$ ]] ||
      [[ $1 =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/[A-Za-z0-9._~%/+-]*)?$ ]]
  }
  valid_version() { [[ $1 =~ ^[0-9A-Za-z][0-9A-Za-z.+_-]*$ ]]; }
  valid_password() {
    local p=$1
    [ -n "$p" ] || return 1
    case $p in *$'\n'* | *$'\r'*) return 1 ;; esac
    [ "$(printf '%s' "$p" | wc -c)" -le 1024 ]
  }
  is_ip() { [[ $1 =~ ^[0-9.]+$ || $1 == *:* ]]; }
  url_host() { if [[ $1 == *:* ]]; then printf '[%s]' "$1"; else printf '%s' "$1"; fi; }

  conf_get() { sed -n "s/^$1=//p" "$ETC/install.conf" 2>/dev/null | sed -n '1p' || true; }

  # Environment

  # shellcheck disable=SC1091
  detect_distro() {
    local id='' like='' pretty='' word
    if [ -r "$ROOT/etc/os-release" ]; then
      id=$(. "$ROOT/etc/os-release" && printf '%s' "${ID:-}")
      like=$(. "$ROOT/etc/os-release" && printf '%s' "${ID_LIKE:-}")
      pretty=$(. "$ROOT/etc/os-release" && printf '%s' "${PRETTY_NAME:-}")
    fi
    [ -z "$pretty" ] || DISTRO=$pretty
    for word in $id $like; do
      case $word in
        debian | ubuntu) PM=apt; PM_PACKAGE=whiptail ;;
        rhel | centos | rocky | almalinux | fedora | ol)
          PM=dnf; PM_PACKAGE=newt
          command -v dnf >/dev/null 2>&1 || PM=yum
          ;;
        opensuse* | sles | suse) PM=zypper; PM_PACKAGE=newt ;;
        arch | manjaro | endeavouros) PM=pacman; PM_PACKAGE=libnewt ;;
      esac
      [ -z "$PM" ] || break
    done
  }

  preflight() {
    local missing=() tool
    if [ "$DRY" != 1 ] && ! staged; then
      [ "$(id -u)" = 0 ] || die "run as root, for example with sudo"
      [ -d /run/systemd/system ] || die "systemd must be the init system (PID 1)"
      case $(uname -m) in x86_64 | amd64) ;; *) die "this bundle is amd64 only; this machine is $(uname -m)" ;; esac
    elif ! staged; then
      [ "$(id -u)" = 0 ] || warn "not root: a real run needs root, this dry run only prints"
    fi
    for tool in curl tar sha256sum openssl timeout sync; do
      command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
    done
    [ ${#missing[@]} -eq 0 ] || die "missing required commands: ${missing[*]}; install them with your package manager and run again"
    detect_distro
    if [ -z "$PM" ]; then
      warn "unrecognised distribution ($DISTRO); continuing because systemd is present"
    fi
    say "Distribution: $DISTRO (package manager: ${PM:-unknown})"
  }

  have_terminal() { ( : </dev/tty ) 2>/dev/null; }

  ensure_whiptail() {
    command -v whiptail >/dev/null 2>&1 && return 0
    [ "$DRY" != 1 ] || { say "[dry-run] would offer to install $PM_PACKAGE (whiptail) with ${PM:-no known package manager}"; return 0; }
    [ -n "$PM" ] || die "whiptail is not installed and the package manager is unknown; install whiptail or use --unattended"
    local answer
    read -r -p "The installer wizard needs whiptail. Install package $PM_PACKAGE with $PM? [y/N] " answer </dev/tty
    case $answer in y | Y | yes | YES) ;; *) die "whiptail is required for the wizard; install it or use --unattended" ;; esac
    case $PM in
      apt) apt-get install -y whiptail ;;
      dnf) dnf install -y newt ;;
      yum) yum install -y newt ;;
      zypper) zypper --non-interactive install newt ;;
      pacman) pacman -S --noconfirm libnewt ;;
    esac
  }

  # Terminal wizard

  tui() { whiptail --title "Nex Controller" "$@" 3>&1 1>&2 2>&3 </dev/tty; }
  ask_input() { tui --inputbox "$1" 10 70 "$2" || die "cancelled"; }
  ask_password() { tui --passwordbox "$1" 10 70 || die "cancelled"; }
  ask_yesno() { whiptail --title "Nex Controller" --yesno "$1" 18 72 </dev/tty; }

  first_address() {
    local ip
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | sed -n '1p' || true)
    [ -n "$ip" ] || ip=$(hostname -I 2>/dev/null | cut -d' ' -f1 || true)
    printf '%s' "$ip"
  }

  wizard() {
    local reconfigure=$1 value
    value=$(tui --menu "Update channel" 12 70 2 stable "Stable releases" dev "Development builds (pre-releases)") || die "cancelled"
    CHANNEL=$value
    while :; do
      ADDRESS=$(ask_input "Controller address: the IP address or DNS name that hosts and browsers use to reach this Controller." "${ADDRESS:-$(first_address)}")
      valid_address "$ADDRESS" && break
      whiptail --title "Nex Controller" --msgbox "That is not a valid IP address or DNS name." 8 60 </dev/tty
    done
    while :; do
      PORT=$(ask_input "HTTPS port (1024-65535)." "${PORT:-8443}")
      valid_port "$PORT" && break
      whiptail --title "Nex Controller" --msgbox "The port must be a number from 1024 to 65535." 8 60 </dev/tty
    done
    if [ "$reconfigure" = 1 ]; then
      value=$(tui --menu "Certificate" 12 70 3 keep "Keep the current certificate" generate "Generate a new self-signed certificate" files "Use an existing certificate and key") || die "cancelled"
    else
      value=$(tui --menu "Certificate" 12 70 2 generate "Generate a self-signed certificate (10 years)" files "Use an existing certificate and key") || die "cancelled"
    fi
    TLS_MODE=$value
    if [ "$TLS_MODE" = files ]; then
      while :; do
        TLS_CERT=$(ask_input "Path of the certificate (PEM)." "$TLS_CERT")
        TLS_KEY=$(ask_input "Path of the private key (PEM)." "$TLS_KEY")
        check_tls_files && break
        whiptail --title "Nex Controller" --msgbox "The certificate and key are unreadable or do not match." 8 60 </dev/tty
      done
    fi
    if [ "$reconfigure" = 1 ] || [ "$HAVE_DATA" = 1 ]; then return 0; fi
    while :; do
      PASSWORD=$(ask_password "Password for the first administrator (user root).")
      [ "$PASSWORD" = "$(ask_password "Confirm the password.")" ] && valid_password "$PASSWORD" && break
      whiptail --title "Nex Controller" --msgbox "The passwords differ, or the password is empty, longer than 1024 bytes or contains a line break." 9 64 </dev/tty
    done
  }

  summary() {
    local text
    text="Channel: $CHANNEL\nAddress: https://$(url_host "$ADDRESS"):$PORT/\nCertificate: $TLS_MODE\nUpdate server: $UPDATES_URL\n"
    [ "$HAVE_DATA" = 0 ] || text+="\nExisting Controller data in /var/lib/nex-controller is kept; the administrator password is not changed."
    ask_yesno "$text\nContinue?" || die "cancelled"
  }

  # Check wizard answers

  check_tls_files() {
    [ -r "$TLS_CERT" ] && [ -r "$TLS_KEY" ] || return 1
    [ "$(openssl x509 -in "$TLS_CERT" -noout -pubkey 2>/dev/null)" = "$(openssl pkey -in "$TLS_KEY" -pubout 2>/dev/null)" ] &&
      [ -n "$(openssl x509 -in "$TLS_CERT" -noout -pubkey 2>/dev/null)" ]
  }

  validate_answers() {
    case $CHANNEL in stable | dev) ;; *) die "--channel must be stable or dev" ;; esac
    valid_address "$ADDRESS" || die "--address must be an IP address or DNS name"
    valid_port "$PORT" || die "--port must be a number from 1024 to 65535"
    valid_url "$DOWNLOADS_URL" || die "the downloads address must be https (http only to localhost)"
    valid_url "$UPDATES_URL" || die "the updates address must be https (http only to localhost)"
    if [ "$TLS_MODE" = files ]; then
      [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ] || die "--tls-cert and --tls-key go together"
      check_tls_files || die "the TLS certificate and key are unreadable or do not match"
    fi
    if [ -n "$PASSWORD_FILE" ]; then
      [ -r "$PASSWORD_FILE" ] || die "cannot read $PASSWORD_FILE"
      [ "$(tr -d '\0' <"$PASSWORD_FILE" | wc -c)" = "$(wc -c <"$PASSWORD_FILE")" ] || die "the password file contains a NUL byte"
      PASSWORD=$(<"$PASSWORD_FILE")
      valid_password "$PASSWORD" || die "the administrator password must be non-empty, at most 1024 bytes, one line"
    fi
    if [ "$INSTALLED" = 0 ] && [ "$HAVE_DATA" = 0 ] && [ -z "$PASSWORD" ]; then
      die "a new install needs --admin-password-file"
    fi
  }

  # Download and verification

  json_string() { tr -d '\n' | sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p"; }
  json_number() { tr -d '\n' | sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\\([0-9][0-9]*\\).*/\\1/p"; }

  fetch_pointer() {
    local path=nex-controller.json pointer
    [ "$CHANNEL" != dev ] || path=dev/nex-controller.json
    say "Fetching $DOWNLOADS_URL/$path"
    pointer=$(curl -fsSL --connect-timeout 20 --max-time 60 --max-filesize 65536 "$DOWNLOADS_URL/$path") || {
      [ "$DRY" = 1 ] && { warn "cannot fetch the release pointer; the dry run continues without it"; VERSION='<version>'; SEQUENCE='<sequence>'; return 0; }
      die "cannot fetch the release pointer from $DOWNLOADS_URL/$path"
    }
    [ "$(json_number format <<<"$pointer")" = 1 ] || die "the release pointer has an unsupported format"
    [ "$(json_string channel <<<"$pointer")" = "$CHANNEL" ] || die "the release pointer is for another channel"
    VERSION=$(json_string version <<<"$pointer")
    SHA256=$(json_string sha256 <<<"$pointer")
    BYTES=$(json_number bytes <<<"$pointer")
    SEQUENCE=$(json_number sequence <<<"$pointer")
    BUNDLE_URL=$(json_string url <<<"$pointer")
    valid_version "$VERSION" || die "the release pointer has an invalid version"
    [[ $SHA256 =~ ^[0-9a-f]{64}$ ]] || die "the release pointer has an invalid sha256"
    [[ $BYTES =~ ^[0-9]+$ ]] || die "the release pointer has an invalid size"
    valid_url "$BUNDLE_URL" || die "the release pointer has an invalid bundle address"
    [[ $SEQUENCE =~ ^[1-9][0-9]*$ ]] || die "the release pointer has an invalid sequence"
  }

  download_bundle() {
    local archive="$WORK/bundle.tar.gz" name entry
    say "Downloading $BUNDLE_URL"
    curl -fSL --retry 3 --connect-timeout 20 --max-filesize "$BYTES" -o "$archive" "$BUNDLE_URL" || die "download failed"
    [ "$(wc -c <"$archive")" = "$BYTES" ] || die "the downloaded bundle has the wrong size; nothing was installed"
    [ "$(sha256sum "$archive" | cut -d' ' -f1)" = "$SHA256" ] || die "the downloaded bundle does not match its sha256; nothing was installed"
    name="nex-controller-$VERSION"
    while IFS= read -r entry; do
      case $entry in /* | ../* | */../* | */.. | ..) die "the bundle contains an unsafe path: $entry" ;; esac
      case $entry in "$name" | "$name"/*) ;; *) die "the bundle has files outside $name/: $entry" ;; esac
    done < <(tar -tzf "$archive")
    if tar -tvzf "$archive" | cut -c1 | grep -v '[-d]' >/dev/null; then
      die "the bundle contains links or device files"
    fi
    # Extracted straight into the releases directory (same filesystem as the final name, so the last step is a rename
    # and the files take /opt's SELinux labels), never through a temporary directory.
    local tree="$OPT/releases/$VERSION.partial" required missing=''
    run install -d -m 0755 "$OPT" "$OPT/releases"
    rm -rf "$tree"
    mkdir "$tree"
    tar -xzf "$archive" -C "$tree" --strip-components=1 --no-same-owner
    for required in bin/nex-controller share/trust.json lib/nex-controller-console "${UNIT_FILES[@]/#/lib/systemd/}"; do
      [ -f "$tree/$required" ] || missing=$required
    done
    if [ "$(cat "$tree/VERSION" 2>/dev/null)" != "$VERSION" ]; then missing=VERSION; fi
    if [ -n "$missing" ]; then
      rm -rf "$tree"
      die "the bundle is missing or has a wrong $missing"
    fi
    chmod 0755 "$tree" "$tree/bin/nex-controller" "$tree/lib/nex-controller-console"
    staged || chown -R root:root "$tree"
  }

  # The installer is the only writer of the first update-helper state: the no-downgrade floor starts at the sequence of
  # the release it installs (the helper refuses to work without it). state.json is root-only, in the format the helper reads.
  seed_update_state() {
    [ "$DRY" != 1 ] || return 0
    printf '{"installed_sequence":%s}\n' "$SEQUENCE" | put "$UPDATE_STATE/state.json" 0600 root
  }

  # Installation

  make_certificate() {
    local san="DNS:localhost,IP:127.0.0.1"
    if is_ip "$ADDRESS"; then san="IP:$ADDRESS,$san"; else san="DNS:$ADDRESS,$san"; fi
    if [ "$DRY" = 1 ]; then
      say "[dry-run] generate a 10-year self-signed ECDSA P-256 certificate for $ADDRESS ($san)"
      return 0
    fi
    workdir
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=$ADDRESS" \
      -addext "subjectAltName=$san" -keyout "$WORK/tls.key" -out "$WORK/tls.crt" 2>/dev/null || die "cannot generate the certificate"
    TLS_CERT=$WORK/tls.crt
    TLS_KEY=$WORK/tls.key
  }

  write_tls() {
    case $TLS_MODE in
      keep) return 0 ;;
      generate) make_certificate ;;
    esac
    [ "$DRY" != 1 ] || [ "$TLS_MODE" != generate ] || { say "[dry-run] install the certificate and key into $ETC (tls.key mode 0640 group $SERVICE_USER)"; return 0; }
    inst "$TLS_CERT" "$ETC/tls.crt" 0644 root
    inst "$TLS_KEY" "$ETC/tls.key" 0640 "$SERVICE_USER"
  }

  write_config() {
    printf 'method=bundle\nchannel=%s\nupdates_url=%s\nlisten=:%s\n' "$CHANNEL" "$UPDATES_URL" "$PORT" | put "$ETC/install.conf" 0644 root
  }

  create_user() {
    id "$SERVICE_USER" >/dev/null 2>&1 && return 0
    if staged && [ "$DRY" != 1 ]; then return 0; fi
    local shell
    shell=$(command -v nologin 2>/dev/null || true)
    [ -n "$shell" ] || for shell in /usr/sbin/nologin /sbin/nologin /usr/bin/nologin /bin/false; do [ -x "$shell" ] && break; done
    run useradd --system --user-group --no-create-home --home-dir /var/lib/nex-controller --shell "$shell" "$SERVICE_USER"
  }

  switch_release() {
    local release="$OPT/releases/$VERSION" previous='' entry
    run install -d -m 0755 "$OPT" "$OPT/releases"
    if [ "$DRY" = 1 ]; then
      say "[dry-run] unpack the verified bundle to $release and point $OPT/current at it"
      say "[dry-run] record installed_sequence $SEQUENCE in $UPDATE_STATE/state.json (mode 0600), the floor that refuses downgrades"
      return 0
    fi
    if [ -L "$OPT/current" ]; then previous=$(basename "$(readlink "$OPT/current")"); fi
    if [ "$previous" != "$VERSION" ]; then
      rm -rf "$release"
      mv -T "$OPT/releases/$VERSION.partial" "$release"
      # A new release must carry the labels of /opt, not of a temporary directory (SELinux on the RHEL family).
      if ! staged && command -v restorecon >/dev/null 2>&1; then restorecon -R "$release" || warn "restorecon failed on $release"; fi
    else
      rm -rf "$OPT/releases/$VERSION.partial"
    fi
    ln -sfn "releases/$VERSION" "$OPT/current.new"
    mv -T "$OPT/current.new" "$OPT/current"
    for entry in "$OPT"/releases/*; do
      case $(basename "$entry") in "$VERSION" | "$previous") ;; *) rm -rf "$entry" ;; esac
    done
  }

  seed_update_helper() {
    local dir="$OPT/update-helper" tmp
    [ -e "$dir/nex-controller" ] && return 0
    if [ "$DRY" = 1 ]; then
      say "[dry-run] atomically seed $dir/nex-controller from the installed release"
      return 0
    fi
    run install -d -m 0755 "$dir"
    tmp=$(mktemp "$dir/.nex-controller.XXXXXX")
    if ! inst "$1" "$tmp" 0755 root ||
       ! sync -f "$tmp" || ! mv -f "$tmp" "$dir/nex-controller"; then
      rm -f "$tmp"
      return 1
    fi
    sync -f "$dir"
  }

  wait_healthy() {
    local url="https://127.0.0.1:$PORT/" deadline remaining status expected actual
    if [ "$DRY" = 1 ]; then say "[dry-run] wait up to 2 minutes for $url"; return 0; fi
    staged && return 0
    say "Waiting for the Controller to answer on port $PORT..."
    workdir
    expected=$(openssl x509 -in "$ETC/tls.crt" -outform DER 2>/dev/null | sha256sum) || return 1
    deadline=$((SECONDS + 120))
    while [ "$SECONDS" -lt "$deadline" ]; do
      remaining=$((deadline - SECONDS))
      [ "$remaining" -le 5 ] || remaining=5
      # Inspect the leaf from the same TLS connection as the response; supplied certificates
      # need not name loopback and may be signed by a CA not in the system trust store.
      printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
        timeout "$remaining" openssl s_client -connect "127.0.0.1:$PORT" -showcerts -ign_eof >"$WORK/health-response" 2>/dev/null || true
      status=$(sed -n '/^HTTP\/1\.[01] /{p;q;}' "$WORK/health-response")
      actual=$(openssl x509 -in "$WORK/health-response" -outform DER 2>/dev/null | sha256sum) || actual=''
      if [[ $status =~ ^HTTP/1\.[01]\ 2[0-9][0-9]([[:space:]]|$) ]] && [ "$actual" = "$expected" ]; then return 0; fi
      remaining=$((deadline - SECONDS))
      [ "$remaining" -gt 0 ] || break
      [ "$remaining" -le 2 ] || remaining=2
      sleep "$remaining"
    done
    return 1
  }

  print_result() {
    local fingerprint
    fingerprint=$(openssl x509 -in "$ETC/tls.crt" -noout -fingerprint -sha256 2>/dev/null | sed 's/^[^=]*=//')
    say ""
    say "Nex Controller is running."
    say "  URL:         https://$(url_host "$ADDRESS"):$PORT/"
    say "  Sign in as:  root"
    say "  Certificate: SHA-256 $fingerprint"
    say "Compare the fingerprint with the one your browser shows before trusting it."
    say "Update it from Settings > Updates, or run: nex-controller status"
  }

  install_console() {
    command -v python3 >/dev/null 2>&1 || { warn "python3 is missing, so the nex-controller console command was not installed"; return 0; }
    run install -d -m 0755 "$(dirname "$CONSOLE")"
    run ln -sfn /opt/nex-controller/current/lib/nex-controller-console "$CONSOLE"
  }

  do_install() {
    fetch_pointer
    if [ "$DRY" != 1 ]; then
      workdir
      download_bundle
    else
      say "[dry-run] download the bundle, verify its size and sha256, and check its contents"
    fi
    create_user
    run install -d -m 0755 "$ETC" "$UPDATE_STATE"
    seed_update_state
    seed_update_helper "$OPT/releases/$VERSION.partial/bin/nex-controller"
    switch_release
    local unit
    write_tls
    write_config
    if [ -n "$PASSWORD" ]; then
      printf '%s' "$PASSWORD" | put "$ETC/admin-password" 0640 "$SERVICE_USER"
    fi
    for unit in "${UNIT_FILES[@]}"; do
      inst "$OPT/current/lib/systemd/$unit" "$UNITS/$unit" 0644 root
    done
    install_console
    run systemctl daemon-reload
    run systemctl enable --now nex-controller.service nex-controller-update.path
    if ! wait_healthy; then
      die "the Controller did not answer within 2 minutes; see: journalctl -u nex-controller (the first-administrator password file $ETC/admin-password is kept; run this installer again once the cause is fixed and it is deleted after the first healthy start)"
    fi
    [ "$DRY" = 1 ] && { say "[dry-run] remove $ETC/admin-password after the first healthy start, then print the URL and certificate fingerprint"; return 0; }
    rm -f "$ETC/admin-password"
    print_result
  }

  do_reconfigure() {
    run install -d -m 0755 "$ETC"
    seed_update_helper "$OPT/current/bin/nex-controller"
    write_tls
    write_config
    run systemctl restart nex-controller.service
    wait_healthy || die "the Controller did not answer within 2 minutes; see: journalctl -u nex-controller"
    [ "$DRY" = 1 ] && return 0
    # An administrator password left by an install that did not become healthy has done its job once the Controller answers.
    rm -f "$ETC/admin-password"
    print_result
  }

  do_update() {
    local id waited=0 state
    id="installer-$(date +%s)-$RANDOM"
    if [ "$DRY" = 1 ]; then
      say "[dry-run] write $DATA/update-request.json asking the update helper to apply the newest release"
      return 0
    fi
    [ ! -e "$DATA/update-request.json" ] || die "an update request is already waiting"
    printf '{"id":"%s","action":"apply"}\n' "$id" | put "$DATA/update-request.json" 0600 "$SERVICE_USER" "$SERVICE_USER"
    say "Asked the update helper to apply the newest release (request $id)."
    staged && return 0
    while [ $waited -lt 900 ]; do
      sleep 5
      waited=$((waited + 5))
      if grep -q "\"id\" *: *\"$id\"" "$UPDATE_STATE/status.json" 2>/dev/null; then
        state=$(tr -d '\n' <"$UPDATE_STATE/status.json" | sed -n 's/.*"state" *: *"\([a-z_]*\)".*/\1/p')
        case $state in
          succeeded) say "The update finished."; return 0 ;;
          failed | rolled_back) die "the update ended as $state; see: nex-controller status" ;;
        esac
      fi
    done
    warn "the update is still running; follow it with: nex-controller status"
  }

  do_uninstall() {
    local unit
    if [ "$UNATTENDED" = 0 ] && [ "$DRY" = 0 ]; then
      ask_yesno "Remove Nex Controller? Its data and configuration are kept unless you chose --purge." || die "cancelled"
      if [ "$PURGE" = 1 ]; then
        ask_yesno "--purge permanently deletes the Controller database, certificates and configuration. Delete them?" || die "cancelled"
      fi
    fi
    run systemctl disable --now nex-controller-update.path nex-controller-update.service nex-controller.service || warn "could not stop every unit (already removed?)"
    for unit in "${UNIT_FILES[@]}"; do run rm -f "$UNITS/$unit"; done
    run systemctl daemon-reload
    run rm -rf "$OPT"
    if [ "$DRY" = 1 ] || [ "$(readlink "$CONSOLE" 2>/dev/null || true)" = /opt/nex-controller/current/lib/nex-controller-console ]; then
      run rm -f "$CONSOLE"
    fi
    if [ "$DRY" = 1 ] || id "$SERVICE_USER" >/dev/null 2>&1; then
      staged || run userdel "$SERVICE_USER"
    fi
    if [ "$PURGE" = 1 ]; then
      run rm -rf "$DATA" "$ETC" "$UPDATE_STATE"
    else
      say "Kept $DATA and $ETC; add --purge to remove them."
    fi
  }

  # Arguments

  while [ $# -gt 0 ]; do
    case $1 in
      --channel | --address | --port | --tls-cert | --tls-key | --admin-password-file | --downloads-url | --updates-url)
        [ $# -ge 2 ] || die "$1 needs a value"
        case $1 in
          --channel) CHANNEL=$2 ;;
          --address) ADDRESS=$2 ;;
          --port) PORT=$2 ;;
          --tls-cert) TLS_CERT=$2 ;;
          --tls-key) TLS_KEY=$2 ;;
          --admin-password-file) PASSWORD_FILE=$2 ;;
          --downloads-url) DOWNLOADS_URL=${2%/} ;;
          --updates-url) UPDATES_URL=${2%/}; UPDATES_SET=1 ;;
        esac
        shift 2
        ;;
      --unattended) UNATTENDED=1; shift ;;
      --dry-run) DRY=1; shift ;;
      --uninstall) UNINSTALL=1; shift ;;
      --purge) PURGE=1; shift ;;
      -h | --help) usage; return 0 ;;
      *) usage >&2; die "unknown option $1" ;;
    esac
  done
  DOWNLOADS_URL=${DOWNLOADS_URL%/}
  UPDATES_URL=${UPDATES_URL%/}
  [ "$PURGE" = 0 ] || [ "$UNINSTALL" = 1 ] || die "--purge only goes with --uninstall"
  [ -z "$TLS_CERT$TLS_KEY" ] || { [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ]; } || die "--tls-cert and --tls-key go together"
  [ -z "$TLS_CERT" ] || TLS_MODE=files
  [ -z "$PORT" ] || valid_port "$PORT" || die "--port must be a number from 1024 to 65535"
  [ -z "$ADDRESS" ] || valid_address "$ADDRESS" || die "--address must be an IP address or DNS name"
  [ -z "$CHANNEL" ] || case $CHANNEL in stable | dev) ;; *) die "--channel must be stable or dev" ;; esac
  valid_url "$DOWNLOADS_URL" || die "the downloads address must be https (http only to localhost)"
  valid_url "$UPDATES_URL" || die "the updates address must be https (http only to localhost)"

  preflight
  if [ -e "$OPT/current" ] || [ -L "$OPT/current" ]; then INSTALLED=1; fi
  if [ -d "$DATA" ] && [ -n "$(ls -A "$DATA" 2>/dev/null)" ]; then HAVE_DATA=1; fi

  trap '[ -z "$WORK" ] || rm -rf "$WORK"' EXIT

  if [ "$UNINSTALL" = 1 ]; then
    [ "$UNATTENDED" = 1 ] || [ "$DRY" = 1 ] || have_terminal || die "no terminal for the confirmation; use --unattended"
    [ "$UNATTENDED" = 1 ] || [ "$DRY" = 1 ] || ensure_whiptail
    do_uninstall
    return 0
  fi

  local action=install
  if [ "$UNATTENDED" = 0 ]; then
    have_terminal || die "no terminal for the wizard; use --unattended with the options"
    ensure_whiptail
    if [ "$INSTALLED" = 1 ] && [ "$DRY" = 0 ]; then
      action=$(tui --menu "Nex Controller $(cat "$OPT/current/VERSION" 2>/dev/null) is installed." 14 70 4 \
        update "Install the newest release now" reconfigure "Change channel, address, port or certificate" \
        uninstall "Remove the Controller" quit "Do nothing") || die "cancelled"
    fi
  elif [ "$INSTALLED" = 1 ]; then
    action=reconfigure
  fi

  # An installed machine supplies the answers the operator does not repeat.
  if [ "$INSTALLED" = 1 ]; then
    [ -n "$CHANNEL" ] || CHANNEL=$(conf_get channel)
    [ -n "$PORT" ] || PORT=$(conf_get listen | sed 's/^.*://')
    [ -n "$ADDRESS" ] || ADDRESS=$(openssl x509 -in "$ETC/tls.crt" -noout -subject 2>/dev/null | sed -n 's/.*CN *= *//p' || true)
    [ -n "$ADDRESS" ] || ADDRESS=$(first_address)
    if [ -z "$UPDATES_SET" ]; then
      UPDATES_URL=$(conf_get updates_url)
      [ -n "$UPDATES_URL" ] || UPDATES_URL=https://nexvirtualization.com/updates
    fi
    : "${TLS_MODE:=keep}"
  fi

  case $action in
    quit) return 0 ;;
    uninstall) UNINSTALL=1; do_uninstall; return 0 ;;
    update) do_update; return 0 ;;
    reconfigure)
      [ "$UNATTENDED" = 1 ] || { wizard 1; summary; }
      validate_answers
      do_reconfigure
      ;;
    install)
      if [ "$UNATTENDED" = 1 ]; then
        [ -n "$CHANNEL" ] || CHANNEL=stable
        [ -n "$PORT" ] || PORT=8443
        [ -n "$ADDRESS" ] || ADDRESS=$(first_address)
        [ -n "$TLS_MODE" ] || TLS_MODE=generate
      else
        wizard 0
        summary
      fi
      validate_answers
      do_install
      ;;
  esac
}

main "$@"
