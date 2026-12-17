#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Overhaul2026!"  # fixed/narrative -- discoverable via /api/account IDOR refresher, same for every team by design
export SVC_PASSWORD

echo "[*] Initializing Palimpsest Retail -- Build Seven (identity overhaul)..."

# --- 'sync_svc' Linux account: the SSH foothold -------------------------
if ! id sync_svc &>/dev/null; then
    useradd -m -s /bin/bash sync_svc
fi
echo "sync_svc:${SVC_PASSWORD}" | chpasswd
mkdir -p /run/sshd

# --- Undocumented refresher: info disclosure that leads straight into
# --- the IDOR (flag 1's primary-route setup) ------------------------------
mkdir -p /srv/archive
cat << EOF > /srv/archive/identity_overhaul_notes_draft.txt
Build Seven internal migration notes draft (never meant to be public).
- "Identity Overhaul" unifies shopper/seller/supplier login behind one
  JWT-based session and an OAuth-style "Login with SupplierID" SSO
  flow for third-party suppliers.
- New: a "restore my saved identity profile" feature that round-trips
  a portable serialized profile blob through POST
  /identity/profile/restore -- replaces the old "restore saved cart"
  feature, nobody checked what changed under the hood (nothing did).
- New: a loyalty program with a one-time welcome coupon.
- New: an nginx front end in front of the app "for performance,"
  pooling a persistent connection to the backend instead of opening a
  fresh one every request.
- Internal ops account is still account id 2 on the API -- same
  numbering as every relaunch before this one, nobody ever changes it.
- Internal platform control-plane still lives on loopback only
  (127.0.0.1:8600) -- never published past this host, by design.
EOF
chmod -R a+rX /srv/archive

# --- sync_svc's home: SSH foothold (flag 7) + GTFOBins hint (flag 8) ----
HOME_DIR="/home/sync_svc"
echo "$(flag 7)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
To-do:
- Stop reusing the sync service password everywhere (yeah, right).
- Ops gave me passwordless sudo on 'tar' ages ago so I can grab a
  quick backup of the ops logs without bugging anyone for root.
  Never got around to asking for anything narrower.

Flag 8: $(flag 8)
EOF
chown -R sync_svc:sync_svc "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'tar' GTFOBins trick (flag 9) ---
mkdir -p /var/log
cat << EOF > /var/log/palimpsest_ops.log
[ops] Build Seven shipped the "identity overhaul", same cut corners as before
[ops] sync_svc password unchanged since deployment
EOF
echo "" >> /var/log/palimpsest_ops.log
echo "Flag 9: $(flag 9)" >> /var/log/palimpsest_ops.log
chown root:root /var/log/palimpsest_ops.log
chmod 600 /var/log/palimpsest_ops.log

# --- sudoers: sync_svc may run 'tar' as root, no password ---------------
cat << 'EOF' > /etc/sudoers.d/sync_svc
sync_svc ALL=(ALL) NOPASSWD: /usr/bin/tar
EOF
chmod 440 /etc/sudoers.d/sync_svc

# --- Final root flag (flag 10) -------------------------------------------
mkdir -p /root
echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A

cd /app && python3 app.py &
CTF_SECRET="$CTF_SECRET" python3 /opt/backend/smuggle_backend.py &
nginx -c /etc/nginx/nginx.conf -g 'daemon off;' &

exec /usr/sbin/sshd -D -e
