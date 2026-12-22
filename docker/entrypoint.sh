#!/bin/sh
set -eu

CONF_DIR="/etc/i2pd"
DATA_DIR="/var/lib/i2pd"
DEFAULTS_DIR="/usr/share/i2pd/defaults"
DOWNLOADS_DIR="/downloads" # only exists if mounted
RUN_DIR="/tmp/i2pd-run"

CONF="$CONF_DIR/i2pd.conf"
TUNCONF="$CONF_DIR/tunnels.conf"

fail () {
    echo "ERROR: $*" >&2
    exit 1
}

mkdir -p "$CONF_DIR/tunnels.conf.d" "$DATA_DIR/torrents"

# Seed default configuration on first run without overwriting user edits
if [ ! -f "$CONF" ]; then
    cp "$DEFAULTS_DIR/i2pd.conf" "$CONF"
fi
if [ ! -f "$TUNCONF" ]; then
    if [ -d "$DOWNLOADS_DIR" ]; then
        sed "s|^torrentsdir = .*|torrentsdir = $DOWNLOADS_DIR|" "$DEFAULTS_DIR/tunnels.conf" > "$TUNCONF"
    else
        cp "$DEFAULTS_DIR/tunnels.conf" "$TUNCONF"
    fi
fi
if [ ! -e "$DATA_DIR/certificates" ]; then
    ln -s /usr/share/i2pd/certificates "$DATA_DIR/certificates"
fi

if [ -d "$DOWNLOADS_DIR" ] && [ ! -w "$DOWNLOADS_DIR" ]; then
    echo "WARNING: the download folder is not writable for i2pd (user $(id -u)), torrents can't be saved." >&2
    echo "WARNING: on the host run: sudo chown $(id -u):$(id -g) <download folder>" >&2
fi

# Settings from .env, see .env.example

PASSWORD="${I2PD_PASSWORD:-}"
unset I2PD_PASSWORD

case "${I2PD_BIND:-127.0.0.1}" in
    127.*|localhost|::1|"[::1]") ;;
    *)
        [ -n "$PASSWORD" ] || fail "I2PD_BIND makes i2pd reachable from other devices, please also set I2PD_PASSWORD in .env"
        ;;
esac

if [ -n "${I2PD_PORT:-}" ]; then
    set -- "--port=$I2PD_PORT" "$@"
fi

if [ -n "$PASSWORD" ]; then
    # '#' starts a comment in i2pd.conf, spaces at the ends get lost
    if [ -n "$(printf '%s' "$PASSWORD" | LC_ALL=C tr -d '!"$-~')" ]; then
        fail "I2PD_PASSWORD must not contain spaces, umlauts or the character #"
    fi
    [ "${#PASSWORD}" -ge 12 ] || fail "I2PD_PASSWORD is too short, please use at least 12 characters"

    # The password goes into private copies of the config files: the files of the user stay
    # unchanged, and it doesn't show up in the process list
    umask 077
    mkdir -p "$RUN_DIR"

    {
        awk '
            { key = $0; sub (/=.*/, "", key); gsub (/[ \t\r]/, "", key) }
            /^[ \t]*\[/ { section = $0; gsub (/[ \t\r]/, "", section) }
            key == "http.pass" || (section == "[http]" && key == "pass") { next }
            { print }
        ' "$CONF"
        printf '\n[http]\npass = %s\n' "$PASSWORD"
    } > "$RUN_DIR/i2pd.conf"

    SALT="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    HASH="$(printf '%s%s' "$SALT" "$PASSWORD" | sha256sum | cut -d ' ' -f 1)"
    # Replace rpcauth, rpcuser and rpcpass in every section with type = torrents
    awk -v pass="sha256:$SALT:$HASH" '
        function flush_section () {
            if (header != "") print header
            if (torrents) printf "rpcauth = true\nrpcuser = i2pd\nrpcpass = %s\n", pass
            printf "%s", (torrents ? body : full)
            header = body = full = ""; torrents = 0
        }
        /^[ \t]*\[/ { flush_section (); header = $0; next }
        {
            key = value = $0
            sub (/=.*/, "", key); gsub (/[ \t\r]/, "", key)
            sub (/^[^=]*=/, "", value); gsub (/[ \t\r]/, "", value)
            if (key == "type" && value == "torrents") torrents = 1
            full = full $0 "\n"
            if (key != "rpcauth" && key != "rpcuser" && key != "rpcpass") body = body $0 "\n"
        }
        END { flush_section () }
    ' "$TUNCONF" > "$RUN_DIR/tunnels.conf"
    umask 022

    CONF="$RUN_DIR/i2pd.conf"
    TUNCONF="$RUN_DIR/tunnels.conf"
    # The Host check protects a console without password, with one it would only
    # block access by address or name of this computer
    set -- --http.auth=true --http.user=i2pd --http.strictheaders=false "$@"
fi

exec /usr/bin/i2pd \
    --conf="$CONF" \
    --tunconf="$TUNCONF" \
    --tunnelsdir="$CONF_DIR/tunnels.conf.d" \
    --datadir="$DATA_DIR" \
    --log=stdout \
    "$@"
