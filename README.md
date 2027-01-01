# OpenPiste authenticator

Lets scoring devices, remotes and e-scoresheets onto the MQTT broker of a fencing competition, and
keeps everything else off it. It holds the certificate authority (CA) of the deployment, pairs
devices with a six-digit code, and manages the broker's access rules and revocations, as described
in [OpenPiste/protocols](https://github.com/OpenPiste/protocols), `docs/deployment.md`.

It works with any competition software (CMS) that speaks OPP2. The operator uses its own web page,
`https://openpiste.local:3444`.

New to certificates and keys? Start with [Security explained](docs/security-explained.md); what runs
where, with which users and files, is in [The parts](docs/security-components.md).

**Requirements:** Linux with systemd, on the same machine as Mosquitto 2.0 or later; Node.js 20.19
or later with npm (Node 22 or 24 recommended); `openssl`, `python3`, `curl`. Tested on Raspberry Pi
OS, Debian 13 and Ubuntu 24.04.

## Installation

Everything happens on the machine with the broker. It needs internet for this, not afterwards.

1. **Name.** Devices look for `openpiste.local`, so the machine must be called `openpiste`:

   ```bash
   sudo sed -i 's/^127\.0\.1\.1.*/127.0.1.1 openpiste/' /etc/hosts
   sudo hostnamectl set-hostname openpiste
   ```

   There can be only one machine with this name in the network. Restart it now.

2. **Node.js**, if `node --version` shows nothing or an older version. On Debian, Ubuntu and
   Raspberry Pi OS:

   ```bash
   curl -fsSL https://deb.nodesource.com/setup_24.x | sudo bash -
   sudo apt install nodejs
   ```

3. **The authenticator's files.** Download the `.tgz` of the latest
   [release](https://github.com/OpenPiste/authenticator/releases) and unpack it in a folder that
   stays:

   ```bash
   mkdir openpiste-authenticator
   tar -xzf openpiste-authenticator-*.tgz -C openpiste-authenticator --strip-components=1
   cd openpiste-authenticator
   ```

4. **The broker.** `sudo bash scripts/provision-broker.sh` installs what is missing of Mosquitto,
   avahi (which makes the name known in the network) and chrony (the time server for the devices),
   and asks first.

5. **The authenticator:** `sudo bash scripts/install.sh`. It asks who may send scores: only paired
   devices, or, for testing, everybody. `sudo openpiste-authenticator access` changes that later.

   If your competition software runs on this machine, tell it which user that runs as and where it
   wants its certificates. You can also do that later, by running it again:

   ```bash
   sudo bash scripts/install.sh --cms-user <user> --cms-dir <folder> --cms-restart "<command>"
   ```

   `<command>` restarts the software, as that user; it is used after a backup is put back.

   Does it run on another machine? Then take any user and folder here, and copy `ca.crt`,
   `software-client.crt` and `software-client.key` to that machine. Keep the key secret.

6. **The password** of the web page: `sudo openpiste-authenticator password`.

Now open `https://openpiste.local:3444` on a computer in the same network. The browser warns that it
doesn't know the certificate: it comes from your own CA. To stop that warning, install `ca.crt` as a
trusted authority on that computer: `sudo cat /etc/mosquitto/certs/ca.crt` shows it. That file is not
secret.

**Pair a device** on that page: it gives a six-digit code, which you enter on the device. Scoresheets
that run as a web page get a name and a password instead, and you make a supply of those first:
`sudo openpiste-authenticator add-credentials 10`.

**Make a backup** after pairing devices: `sudo openpiste-authenticator backup`.

**To update**, unpack the new version in a new folder, also one that stays, and run its
`scripts/install.sh`. It remembers the options, and devices stay connected.

`sudo openpiste-authenticator` lists all commands.

## For makers of competition software

- The folder of `--cms-dir` gets `ca.crt`, `software-client.crt` and `software-client.key`.
  Connect to `mqtts://openpiste.local:8883` with them. Only this certificate may publish
  `openpiste/+/software/#`.
- `openpiste/_system/authenticator/connection` (retained) has `provisioning_tiers` when only paired
  devices may write. Without that field the system is open: warn your users.
- It also gets `server.crt` and `server.key` for `openpiste.local`, for your own HTTPS if you want.
- You do nothing for pairing. A link to the page is enough.
- For a scoresheet with a name and password, the page shows a QR code that opens
  `https://openpiste.local:3443/escoresheet/`, with both after the `#` (`u=…&p=…`). Is your
  scoresheet somewhere else? Run `sudo systemctl edit openpiste-authenticator`, add these lines, and
  restart it with `sudo systemctl restart openpiste-authenticator`. An empty address gives no QR code.

  ```ini
  [Service]
  Environment=AUTHENTICATOR_SCORESHEET_URL=https://…
  ```
- Optional: two questions over the socket `/run/openpiste-authenticator/admin.sock`, for the user
  of `--cms-user`. `POST /presence` and `POST /crlStatus`, with `[]` as body, answer
  `{ "result": … }`. Show a warning when there is no answer, when `presence` has an `other`
  (a second authenticator on this broker) or when `crlStatus` says the revocation list expires
  soon. Node software can use `client.js`.

## Reporting a security problem

Please don't open an issue. Use [private reporting](https://github.com/OpenPiste/authenticator/security/advisories/new);
see `SECURITY.md`.

## Development

`npm ci`, then `npm test`. The tests run a real Mosquitto in a temporary folder, without root.

GitHub runs them on Node 22 and 24 for every change. A tag such as `v1.2.3`, equal to the version in
`package.json`, makes a release when they pass. A change that other software has to adapt to gets a
new first number.

Rules: every file starts with the MIT header; nothing depends on a particular CMS; every path comes
from `config.js`; SQL statements are prepared once, when a file is loaded.

## History

Written as part of [AtlasCompetitionManager](https://github.com/pietwauters/AtlasCompetitionManager),
which still has the commits from before 30 December 2026 and the design documents.

## Licence

MIT, see `LICENSE`. `web/alpinejs.min.js` is Alpine.js, also MIT.
