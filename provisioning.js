'use strict';
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Piet Wauters
const crypto = require('crypto');
const fs     = require('fs');
const path   = require('path');
const { promisify } = require('util');
const { execFile } = require('child_process'); // only for the sudo push script
const db     = require('./db');
const CA     = require('./ca');
const Slots  = require('./slots');

const execFileAsync = promisify(execFile);

const TICKET_TTL_MINUTES = 5;
// Wrong codes accepted while any code is armed, before all of them are cancelled
// (deployment.md §8, recommended: at most 10).
const MAX_FAILED_CODES = 10;
// How long after a grant the same request gets the same grant again: the component may have
// lost its connection just when the answer was sent (deployment.md §8, "A lost grant").
const REPEAT_GRANT = '-5 minutes';
// How long a used code is still recognised, to alert the operator when it comes in again.
const REUSE_WINDOW = '-1 hour';
const CERT_DAYS = 400; // deployment-scale per docs/level2.md §30.5, not the CA's own multi-year life

// The CRL's own nextUpdate window. A relying party (Mosquitto/OpenSSL) refuses to
// trust a CRL once this window has passed, regardless of whether anything on it
// changed — and this CRL is pushed to the broker (crlRenewal.js: at every start and
// weekly), not fetched live, so a missed push doesn't just risk a late-propagating revocation,
// it eventually rejects every Tier A certificate at once (confirmed the hard way,
// 2026-08-15: a CRL last synced 2026-07-14/15 went stale ~30 days later and broke
// mTLS broker-wide, including the CMS's own always-valid certificate). 180 days
// gives a wide safety margin for an authenticator that is switched off between events;
// actual revocation propagation speed is governed entirely by how often the CRL is
// pushed, not by this window.
const CRL_VALIDITY_DAYS = 180;
// How close to staleness before the CMS surfaces a warning (see getCrlDeploymentStatus).
const CRL_WARNING_DAYS = 14;

const TLS_DIR = CA.TLS_DIR;

const ROLES = ['apparatus', 'scoresheet', 'remote', 'var'];
const DEVICE_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;

// DEPLOYED_CRL: the CRL as installed at the broker. This process can't read it
// (root:mosquitto, 640), but its time can be seen without any rights, and is that of the
// last push: the script always installs a new file.
// PUSH_CRL_SCRIPT: the only part that needs root. refreshCrl below must stay outside it, so
// that the CRL itself keeps belonging to this user.
const { DEPLOYED_CRL, PUSH_CRL_SCRIPT } = require('./config');

const stmtInsertTicket = db.prepare(`
  INSERT INTO tier_a_tickets (code, role, device_label, created_by, expires_at)
  VALUES (@code, @role, @deviceLabel, @createdBy, datetime('now', @ttl))
`);
const stmtFindLiveByCode = db.prepare(`
  SELECT * FROM tier_a_tickets
  WHERE code = ? AND redeemed_at IS NULL AND disarmed_at IS NULL AND expires_at > datetime('now')
`);
const stmtCountArmed = db.prepare(`
  SELECT COUNT(*) AS n FROM tier_a_tickets
  WHERE redeemed_at IS NULL AND disarmed_at IS NULL AND expires_at > datetime('now')
`);
const stmtDisarmAll = db.prepare(`
  UPDATE tier_a_tickets SET disarmed_at = datetime('now')
  WHERE redeemed_at IS NULL AND disarmed_at IS NULL AND expires_at > datetime('now')
`);
// Conditional, so that of two requests with the same code only one redeems it.
const stmtRedeemTicket = db.prepare(`
  UPDATE tier_a_tickets SET redeemed_at = datetime('now'), key_hash = @keyHash
  WHERE id = @id AND redeemed_at IS NULL AND disarmed_at IS NULL AND expires_at > datetime('now')
`);
const stmtSetTicketCert = db.prepare('UPDATE tier_a_tickets SET certificate_id = ? WHERE id = ?');
const stmtFindUsedByCode = db.prepare(`
  SELECT * FROM tier_a_tickets
  WHERE code = ? AND redeemed_at > datetime('now', ?) ORDER BY id DESC LIMIT 1
`);
const stmtFindGrant = db.prepare(`
  SELECT c.serial, c.role, c.cert_pem, COALESCE(c.cn, c.role || '-' || c.device_id) AS name
  FROM tier_a_tickets t JOIN tier_a_certificates c ON c.id = t.certificate_id
  WHERE t.id = ? AND t.redeemed_at > datetime('now', ?) AND c.device_id = ? AND c.revoked_at IS NULL
`);
// Opens a closed alert again: this is another request.
const stmtMarkReused = db.prepare(`
  UPDATE tier_a_tickets SET reused_at = datetime('now'), reused_by = ?, reuse_closed_at = NULL WHERE id = ?
`);
const stmtListReused = db.prepare(`
  SELECT t.id, t.device_label, t.role, t.redeemed_at, t.reused_at, t.reused_by,
         c.id AS certificate_id, c.device_id
  FROM tier_a_tickets t JOIN tier_a_certificates c ON c.id = t.certificate_id
  WHERE t.reused_at IS NOT NULL AND t.reuse_closed_at IS NULL ORDER BY t.reused_at DESC
`);
const stmtCloseReused = db.prepare(`
  UPDATE tier_a_tickets SET reuse_closed_at = datetime('now')
  WHERE id = ? AND reused_at IS NOT NULL AND reuse_closed_at IS NULL
`);
const stmtCloseReusedByCert = db.prepare(`
  UPDATE tier_a_tickets SET reuse_closed_at = datetime('now')
  WHERE certificate_id = ? AND reused_at IS NOT NULL AND reuse_closed_at IS NULL
`);
const stmtListTickets = db.prepare(`
  SELECT id, code, role, device_label, created_at, expires_at, redeemed_at, disarmed_at
  FROM tier_a_tickets ORDER BY created_at DESC LIMIT 50
`);

const stmtInsertCert = db.prepare(`
  INSERT INTO tier_a_certificates (serial, device_id, role, device_label, cert_pem, cn)
  VALUES (@serial, @deviceId, @role, @deviceLabel, @certPem, @cn)
`);
const stmtFindCertById = db.prepare('SELECT * FROM tier_a_certificates WHERE id = ?');
const stmtListCerts = db.prepare(`
  SELECT id, serial, device_id, role, device_label, COALESCE(cn, role || '-' || device_id) AS cn, issued_at, revoked_at
  FROM tier_a_certificates ORDER BY issued_at DESC
`);
const stmtRevokeCertRow = db.prepare(`
  UPDATE tier_a_certificates SET revoked_at = datetime('now') WHERE id = ?
`);
const stmtFindActiveCertsForDevice = db.prepare(`
  SELECT id FROM tier_a_certificates
  WHERE device_id = ? AND role = ? AND revoked_at IS NULL AND id != ?
`);
// Still valid, although their device_id has a newer certificate for the same role.
const stmtListReplaced = db.prepare(`
  SELECT o.id, o.device_id, o.role, o.device_label, o.issued_at, n.device_label AS new_label, n.issued_at AS new_issued_at
  FROM tier_a_certificates o
  JOIN tier_a_certificates n ON n.id = (
    SELECT MAX(id) FROM tier_a_certificates WHERE device_id = o.device_id AND role = o.role AND revoked_at IS NULL
  )
  WHERE o.id < n.id AND o.revoked_at IS NULL AND o.kept_at IS NULL
    AND o.issued_at > datetime('now', '-${CERT_DAYS} days')
  ORDER BY o.id
`);
const stmtKeep = db.prepare(`UPDATE tier_a_certificates SET kept_at = datetime('now') WHERE id = ?`);
const stmtAskAgain = db.prepare('UPDATE tier_a_certificates SET kept_at = NULL WHERE device_id = ? AND role = ?');
const stmtFindLegacyCert = db.prepare(`
  SELECT 1 FROM tier_a_certificates
  WHERE role = ? AND device_id = ? AND cn IS NULL AND revoked_at IS NULL
`);
const stmtCountActiveByCn = db.prepare(`
  SELECT COUNT(*) AS n FROM tier_a_certificates WHERE cn = ? AND revoked_at IS NULL
`);
const stmtPurgeRevokedCerts = db.prepare(`
  DELETE FROM tier_a_certificates WHERE revoked_at IS NOT NULL
`);
function randomCode() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, '0');
}

let lastPush = Promise.resolve();

// Counted over all senders together: MQTT doesn't tell who sent a request, and the sender
// chooses its device_id. Issuing another code while one is armed doesn't start a new count.
// A Set of requests, because MQTT can deliver the same one twice.
const failedCodes = new Set();
function countFailedCode(request) {
  if (stmtCountArmed.get().n === 0) { failedCodes.clear(); return; }
  failedCodes.add(crypto.createHash('sha256').update(JSON.stringify(request)).digest('hex'));
  if (failedCodes.size < MAX_FAILED_CODES) return;
  failedCodes.clear();
  const { changes } = stmtDisarmAll.run();
  console.warn(`[authenticator] ${MAX_FAILED_CODES} wrong ticket codes: cancelled ${changes} open code(s)`);
}

// Tickets whose certificate is being signed now.
const signing = new Set();

// For a code that is not valid (any more). A component makes a new key for every request
// (deployment.md §8), so the same key is the same request once more: delivered twice by MQTT, or
// sent again because the answer got lost. It gets the same grant, for a few minutes.
// Another key, or no valid request at all: someone else knew the code.
// Resolves to the grant, { ignore: true }, { refused: true } (too late), or null (not a repeat).
async function repeatedRequest({ code, deviceId, csrPem }) {
  const used = stmtFindUsedByCode.get(code, REUSE_WINDOW);
  if (!used) return null;
  const keyHash = await CA.verifyCsr(csrPem).then(CA.keyFingerprint).catch(() => null);
  if (!keyHash || keyHash !== used.key_hash) {
    stmtMarkReused.run(deviceId, used.id);
    console.warn(`[authenticator] the code of ticket ${used.id} was used a second time, by ${deviceId}; see the pairing page`);
    return null;
  }
  if (signing.has(used.id)) return { ignore: true }; // the answer is on its way
  const grant = stmtFindGrant.get(used.id, REPEAT_GRANT, deviceId);
  if (!grant) return { refused: true };
  return { certPem: grant.cert_pem, caCertPem: CA.caCertificatePem(), serial: grant.serial, name: grant.name, role: grant.role, repeated: true };
}

// Uses up the ticket and picks the name for the certificate in one transaction, so two
// requests can't get the same slot. The name is the authenticator's own choice and maps
// directly to a Mosquitto `user <CN>` ACL stanza: the CSR's subject is discarded.
// Without a slot nothing changes, and the ticket stays valid.
const redeemAndClaim = db.transaction(({ ticket, role, deviceId, keyHash }) => {
  let slot = Slots.claim(role, deviceId);
  if (!slot) {
    // Paired before there were slots: its old name still has its rule at the broker.
    if (!stmtFindLegacyCert.get(role, deviceId)) return { noSlot: true };
    slot = { name: `${role}-${deviceId}`, isNew: false, isLegacy: true };
  }
  if (stmtRedeemTicket.run({ id: ticket.id, keyHash }).changes !== 1) {
    if (slot.isNew) Slots.release(slot.name);
    return null; // redeemed meanwhile
  }
  return slot;
});

const recordCertificate = db.transaction((row, slot, ticketId) => {
  // Again: the slot may have been revoked while the certificate was being signed.
  if (slot && !slot.isLegacy) Slots.hold(slot.name, row.deviceId);
  // The new device can be any of those that were kept: ask about them once more.
  stmtAskAgain.run(row.deviceId, row.role);
  const id = stmtInsertCert.run({ ...row, cn: slot && !slot.isLegacy ? slot.name : null }).lastInsertRowid;
  if (ticketId) stmtSetTicketCert.run(id, ticketId);
  return id;
});

const markRevoked = db.transaction((row) => {
  CA.recordRevocation(row.serial, CA.certificateNotAfter(row.cert_pem));
  stmtRevokeCertRow.run(row.id);
  if (row.cn && stmtCountActiveByCn.get(row.cn).n === 0) Slots.rest(row.cn);
});

const Provisioning = {
  // Operator side — mirrors authenticator/pairing.js's old ticket-code shape, scoped to a
  // single publisher role per docs/level2.md §30.5 ("role" field, never "software").
  // createdBy: who issues it, as a label (the CMS user's name).
  createTicket(role, deviceLabel, createdBy) {
    if (!ROLES.includes(role)) throw new Error(`Invalid role: ${role}`);
    if (stmtCountArmed.get().n === 0) failedCodes.clear();
    let code;
    for (let attempt = 0; attempt < 10; attempt++) {
      code = randomCode();
      if (!stmtFindLiveByCode.get(code)) break;
    }
    const { lastInsertRowid } = stmtInsertTicket.run({
      code, role, deviceLabel: deviceLabel || null, createdBy: createdBy || null,
      ttl: `+${TICKET_TTL_MINUTES} minutes`,
    });
    return { id: lastInsertRowid, code, role, ttlMinutes: TICKET_TTL_MINUTES };
  },

  listTickets() {
    return stmtListTickets.all();
  },

  // Device side, via authenticator/mqttProvisioning.js — verifies the ticket and the
  // CSR, signs it with the authenticator's CA, and records the issuance. Resolves to
  // { certPem, caCertPem, serial, name, role } (with repeated: true for the same request once
  // more), null if the ticket is invalid, expired or already redeemed, { noSlot: true }, or
  // { ignore: true }. Rejects if the CSR is malformed or its signature is invalid.
  async signCertificate({ code, role, deviceId, deviceLabel, csrPem }) {
    if (!ROLES.includes(role)) return null;
    if (!DEVICE_ID_RE.test(deviceId || '')) return null;
    const ticket = stmtFindLiveByCode.get(code);
    if (!ticket || ticket.role !== role) {
      const repeated = ticket ? null : await repeatedRequest({ code, deviceId, csrPem });
      if (repeated) return repeated.refused ? null : repeated;
      countFailedCode([code, deviceId, csrPem]);
      return null;
    }

    // A malformed or tampered CSR is refused before the ticket is used up.
    const publicKey = await CA.verifyCsr(csrPem);
    const slot = redeemAndClaim.immediate({ ticket, role, deviceId, keyHash: CA.keyFingerprint(publicKey) });
    if (!slot) {
      const repeated = await repeatedRequest({ code, deviceId, csrPem });
      return !repeated || repeated.refused ? null : repeated;
    }
    if (slot.noSlot) return slot;

    let issued;
    signing.add(ticket.id);
    try {
      issued = await CA.issueClientCertificate({ cn: slot.name, publicKey, days: CERT_DAYS });
    } catch (e) {
      if (slot.isNew) Slots.release(slot.name);
      throw e;
    } finally {
      signing.delete(ticket.id);
    }
    const { certPem, caCertPem, serial } = issued;
    // The device itself never sends a label in practice (the firmware's
    // /provision form only asks for the ticket code and role) — fall back to
    // whatever the operator typed when issuing the ticket, since that's already
    // the meaningful name for this device and shouldn't need re-entering.
    const label = deviceLabel || ticket.device_label || null;
    // An older certificate of this device_id stays valid: it may belong to another device that
    // is in use (OpenPiste/protocols docs/deployment.md §8). See listReplacedCertificates.
    recordCertificate({ serial, deviceId, role, deviceLabel: label, certPem }, slot, ticket.id);

    return { certPem, caCertPem, serial, name: slot.name, role };
  },

  // The certificate of the CMS's own OPP2 client — the "shouldn't the CMS itself
  // authenticate to the broker" gap. Without it, the CMS connects
  // anonymously and relies on the backward-compat anonymous
  // `topic write openpiste/+/software/#` grant, which also means any other
  // anonymous client on the network can spoof software/* messages the apparatus is
  // spec-required to trust unconditionally (e.g. software/clock's running:false
  // invariant). Unlike every other Tier A device, the CMS needs no ticket and no
  // CSR: the key pair is made here and its public key signed directly. CN is fixed
  // (software-cms): there is exactly one CMS per deployment. Writes the private key
  // and certificate to software-client.{key,crt} (the key never touches
  // the DB, same as the CA's own key) and records the certificate in
  // tier_a_certificates for the same revocation machinery as every other one.
  // dir: where to write them (default: the CA's folder, which is also the CMS's when embedded).
  async issueCmsCertificate(dir = TLS_DIR) {
    const keys = await CA.generateKeyPair();
    const { certPem, caCertPem, serial } = await CA.issueClientCertificate({
      cn: 'software-cms', publicKey: keys.publicKey, days: CERT_DAYS,
    });
    const newId = recordCertificate({
      serial, deviceId: 'cms', role: 'software', deviceLabel: 'Competition software', certPem,
    });
    // There is one CMS, and its certificate is made here: the old one is never of someone else.
    for (const old of stmtFindActiveCertsForDevice.all('cms', 'software', newId)) {
      await this.revokeCertificate(old.id);
    }
    fs.writeFileSync(path.join(dir, 'software-client.key'), await CA.exportPrivateKeyPem(keys.privateKey), { mode: 0o600 });
    fs.writeFileSync(path.join(dir, 'software-client.crt'), certPem);
    return { certPem, caCertPem, serial };
  },

  // Codes that came in again after they were used, until the operator revokes the
  // certificate or closes the alert. Also when the certificate was replaced meanwhile: the
  // broker may not know that yet, and revoking tells it.
  listReusedCodes() {
    return stmtListReused.all();
  },
  closeReusedCode(ticketId) {
    return { closed: stmtCloseReused.run(ticketId).changes };
  },
  closeReusedCodeOf(certificateId) {
    stmtCloseReusedByCert.run(certificateId);
  },

  // For the operator to decide: is it the same device, so that the old one can go?
  listReplacedCertificates() {
    return stmtListReplaced.all();
  },
  keepCertificate(id) {
    return { kept: stmtKeep.run(id).changes };
  },

  listCertificates() {
    return stmtListCerts.all();
  },

  // Records the revocation for the CRL, marks the row revoked and rewrites ca.crl.
  // The broker only knows after pushCrlToBroker(); api.js does both for the operator.
  async revokeCertificate(id) {
    const row = stmtFindCertById.get(id);
    if (!row || row.revoked_at) return row || null;
    markRevoked(row);
    await CA.writeCrl(CRL_VALIDITY_DAYS);
    return stmtFindCertById.get(id);
  },

  // Removes revoked rows from the operator-facing list only — deliberately
  // does NOT touch the revocations or regenerate the CRL, so a previously
  // revoked certificate stays revoked/untrusted at the broker forever, exactly as
  // it should (the CRL is made from authenticator_revocations, not from this table).
  // Purely a "stop showing me old clutter on the page" cleanup,
  // not an un-revoke.
  purgeRevokedCertificates() {
    const { changes } = stmtPurgeRevokedCerts.run();
    return { purged: changes };
  },

  // Unconditionally rewrites data/tls/ca.crl with a fresh Last/Next Update, even if
  // nothing was revoked since the last run: otherwise the deployed CRL's nextUpdate never
  // resets and it goes stale on schedule.
  async refreshCrl() {
    await CA.writeCrl(CRL_VALIDITY_DAYS);
  },

  // Renews the CRL and has the broker load it: admin.html's "Refresh CRL now" button and
  // the automatic renewal (crlRenewal.js). Writes the CRL in this process, so it keeps the
  // right owner, then runs *only* the privileged part through sudo, which needs a one-time
  // sudoers grant for PUSH_CRL_SCRIPT. Without it this rejects with sudo's own "a password
  // is required" on stderr. -n: never wait for a password on a terminal.
  // One push at a time.
  pushCrlToBroker() {
    const push = async () => {
      await this.refreshCrl();
      await execFileAsync('sudo', ['-n', PUSH_CRL_SCRIPT]);
      return { ranAt: new Date().toISOString() };
    };
    lastPush = lastPush.then(push, push);
    return lastPush;
  },

  // No-sudo staleness check for the CMS's own warning banner — see
  // DEPLOYED_CRL. Returns null if the broker/deployed CRL can't be statted
  // at all (e.g. Mosquitto not installed on this machine), which the caller
  // should treat as "unknown," not "stale."
  getCrlDeploymentStatus() {
    let stat;
    try {
      stat = fs.statSync(DEPLOYED_CRL);
    } catch {
      return null;
    }
    const lastSyncedAt = stat.mtime;
    const staleAt = new Date(lastSyncedAt.getTime() + CRL_VALIDITY_DAYS * 86400000);
    const daysRemaining = Math.floor((staleAt.getTime() - Date.now()) / 86400000);
    return {
      lastSyncedAt: lastSyncedAt.toISOString(),
      staleAt: staleAt.toISOString(),
      daysRemaining,
      isStale: daysRemaining <= 0,
      isWarning: daysRemaining <= CRL_WARNING_DAYS,
    };
  },
};

module.exports = Provisioning;
