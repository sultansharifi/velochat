# Velochat v2: running the server

Everything the V2 backend needs runs on **one Linux server** with Docker:

| Service | What it does | Listens on |
|---|---|---|
| `server` | Velochat API (Rust) | 127.0.0.1:8080 only |
| `postgres` | Database (PostgreSQL 16) | 127.0.0.1:5432 only |
| `caddy` | HTTPS front door; automatic Let's Encrypt certificates | 80, 443 (tcp+udp) |
| `livekit` | Group-call media router | 127.0.0.1:7880 (signalling via Caddy), 7881/tcp, 50000–50999/udp |
| `coturn` | TURN relay for calls | 3478 udp/tcp, 5349/tcp, 49160–49999/udp |

One domain name serves everything (`chat.example.org` in the examples): the API under `/v1/`,
call signalling under `/rtc`, and the Android passkey file under `/.well-known/assetlinks.json`.

**Secrets never leave the server.** `bootstrap.sh` generates the database passwords, the TURN
and LiveKit secrets and the sealed-sender certificate on the server itself, in
`/opt/velochat/secrets` (readable by root only). Nothing secret is in this repository. GitHub
holds only a restricted SSH key that can run `deploy.sh` and nothing else (step 8).

Tested end to end by `test/stack-test.sh`, in CI on every change
(`.github/workflows/v2-server-image.yml`).

## What you need

* A server with Ubuntu 24.04 (x86-64 or ARM64, e.g. Oracle Cloud Ampere), 2 vCPU, 4 GB RAM,
  40 GB disk and a public IPv4 address. The exact
  model and price are confirmed at the first real-test milestone. **Buy nothing before that.**
* A domain name, with an `A` record for `chat.<your domain>` pointing at the server's IPv4.
* For off-site backups: a Backblaze B2 account (the first 10 GB are free).

## 1. First login and SSH

From your computer: `ssh root@SERVER_IP`. Then allow only key logins:

    sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
    systemctl restart ssh

(Make sure your SSH key works first, or you will lock yourself out.)

## 2. Get the code and the image tag

    apt-get update && apt-get install -y git
    git clone https://github.com/sultansharifi/velochat.git /root/velochat

The server image tag is shown on the newest green run of **v2 server image + deploy kit** on
the Actions tab (for example `sha-0123456789ab`). Once, on GitHub: Packages →
`velochat-server` → Package settings → change visibility to **public**, so the server can
download it without a token (the image is open source and holds no secrets).

## 3. Bootstrap

    /root/velochat/v2/deploy/bootstrap.sh --domain chat.example.org --ip SERVER_IP --tag sha-0123456789ab

This installs Docker, the firewall and automatic security updates, generates every secret,
starts all services and prints two things:

* **BACKUP KEY**: save it in your password manager **now**. It is shown once and is the only
  way to read a backup.
* The two `--dart-define` values the apps are built with (server URL and trust root). The trust
  root is public; it is also stored in `/opt/velochat/trust_root_public.txt`.

Check: `curl https://chat.example.org/healthz` answers `{"status":"ok"}`.

## 4. Firewall

`bin/firewall.sh` (run by bootstrap) closes everything except SSH (rate limited), HTTPS, TURN
and call media. The database, the API port and call signalling are never reachable from
outside. Check with `ufw status verbose`.

## 5. Health monitoring

`velochat-monitor.timer` runs `bin/monitor.sh` every 5 minutes. It checks the public `/healthz`,
that every service runs, disk space, backup age and certificate expiry. Problems go to
`journalctl -t velochat-monitor`. To be alerted on your phone, add to `/opt/velochat/.env`:

    VELOCHAT_ALERT_URL=https://ntfy.sh/<a long random topic name>
    VELOCHAT_HEARTBEAT_URL=https://hc-ping.com/<check uuid>   # optional dead-man switch

Only the name of the failed check is sent, never user data.

## 6. Off-site encrypted backups

Daily at about 03:17 UTC `bin/backup.sh` dumps the database and the stored (already end-to-end
encrypted) attachments, encrypts both with the backup key's public half, keeps 7 copies locally
and, once configured, copies them to Backblaze B2 for 35 days. To configure B2:

1. In Backblaze: create a **private** bucket, then an application key limited to that bucket.
2. On the server (not in GitHub, not in chat):

       umask 077
       cat > /opt/velochat/secrets/rclone.conf <<'EOF'
       [b2]
       type = b2
       account = <keyID>
       key = <applicationKey>
       [velochat-backup]
       type = alias
       remote = b2:<bucket name>
       EOF
       /opt/velochat/bin/backup.sh     # first off-site copy now

Because only the public key is on the server, someone who steals the server or the bucket still
cannot read the backups.

## 7. Restore

Drill (does not touch the live service; do it monthly):

    /opt/velochat/bin/restore.sh --identity /root/backup.key --from remote:<backup name>

where `/root/backup.key` holds the saved `AGE-SECRET-KEY-…` line (delete it afterwards). List
backups with `rclone --config /opt/velochat/secrets/rclone.conf lsd velochat-backup:`.

Real restore: add `--live`. After losing the whole server, bootstrap a new one (step 3) first,
then run the live restore on it.

## 8. Deploys from GitHub (manual approval)

1. GitHub → Settings → Environments → **New environment** `production` → Required reviewers: you.
2. On the server, make a key for GitHub that may only deploy:

       ssh-keygen -t ed25519 -N '' -C github-deploy -f /root/github-deploy
       echo "command=\"/opt/velochat/bin/deploy-gate.sh\",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding $(cat /root/github-deploy.pub)" \
         >> /home/deploy/.ssh/authorized_keys

3. In the `production` environment add the secrets `DEPLOY_HOST` (the domain),
   `DEPLOY_SSH_KEY` (contents of `/root/github-deploy`, then `shred -u /root/github-deploy`) and
   `DEPLOY_KNOWN_HOSTS` (output of `ssh-keyscan chat.example.org` from your computer).

To release: Actions → **v2 deploy** → Run workflow → tag → approve. `deploy.sh` takes an
encrypted backup, applies new migrations, starts the new server and checks it; if it is not
healthy within a minute, it starts the previous version again automatically. To go back by
hand, run the workflow with action `rollback`, or on the server `/opt/velochat/bin/rollback.sh`.
History: `/opt/velochat/deploy-history.log`.

## 9. Android passkeys

Android lets the app use passkeys for `chat.example.org` only if the domain publishes the app's
signing certificate fingerprint. When the app has a stable signing key, rerun bootstrap with
`--apk-sha256 AA:BB:…`; it writes `/opt/velochat/well-known/assetlinks.json`. The test APKs from
CI are debug-signed and change key on every build, so they cannot sign in on a real server.

## Growing later

* Up to roughly 1,000 active users fit on one 4 GB server (`docs/security/INFRASTRUCTURE_1000_USERS.md`).
* First steps when it gets busy: a larger server (one command at Hetzner, same disk), then
  moving `livekit` + `coturn` to a second server (calls use the most bandwidth), then managed
  PostgreSQL or a replica. The API keeps no state in memory, so several `server` containers
  can run behind Caddy.
