#!/bin/sh
set -eu

CONF_DIR="/etc/i2pd"
DATA_DIR="/var/lib/i2pd"

mkdir -p "$CONF_DIR/tunnels.conf.d" "$DATA_DIR/torrents"

# Seed default configuration on first run without overwriting user edits
if [ ! -f "$CONF_DIR/i2pd.conf" ]; then
    cp /usr/share/i2pd/defaults/i2pd.conf "$CONF_DIR/i2pd.conf"
fi
if [ ! -f "$CONF_DIR/tunnels.conf" ]; then
    cp /usr/share/i2pd/defaults/tunnels.conf "$CONF_DIR/tunnels.conf"
fi
if [ ! -e "$DATA_DIR/certificates" ]; then
    ln -s /usr/share/i2pd/certificates "$DATA_DIR/certificates"
fi

exec /usr/bin/i2pd \
    --conf="$CONF_DIR/i2pd.conf" \
    --tunconf="$CONF_DIR/tunnels.conf" \
    --tunnelsdir="$CONF_DIR/tunnels.conf.d" \
    --datadir="$DATA_DIR" \
    --log=stdout \
    "$@"
