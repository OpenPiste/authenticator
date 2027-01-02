'use strict';
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Piet Wauters
const test   = require('node:test');
const assert = require('node:assert/strict');
const tls = require('tls');
const { X509Certificate, createHash, createPublicKey } = require('crypto');
const { deployment, until, sleep } = require('./setup');

async function running(t) {
  const d = deployment(t);
  const data = await d.create();
  await d.startBroker();
  return { d, data, service: await d.startActive(data) };
}
const fingerprint = (privateKey) => createHash('sha256')
  .update(createPublicKey(privateKey).export({ type: 'spki', format: 'der' })).digest('hex');
const refused = (d, device) => d.connect(device).then((c) => { c.end(true); return false; }, () => true);

test('pairing a device', async (t) => {
  const { d, service } = await running(t);
  const box = await d.pair(service);

  await t.test('gives a certificate from this CA, with a name of its own', () => {
    assert.equal(box.answer.status, 'granted');
    const cert = new X509Certificate(box.cert);
    assert.ok(cert.verify(new X509Certificate(d.ca).publicKey));
    assert.match(cert.subject, /CN=apparatus-01/);
    assert.equal(box.answer.ca_cert.trim(), d.ca.toString().trim());
  });

  await t.test('and access to the broker for its role only', async () => {
    const seen = [];
    const listener = await d.connect();
    listener.on('message', (topic) => seen.push(topic));
    await listener.subscribeAsync('openpiste/#');
    const client = await d.connect(box);
    await client.publishAsync('openpiste/1/apparatus/clock', '{}', { qos: 1 });
    await client.publishAsync('openpiste/1/software/clock', '{}', { qos: 1 });
    await client.publishAsync('openpiste/_system/authenticator/response/x', '{}', { qos: 1 });
    await sleep(300);
    assert.deepEqual(seen.filter((x) => !x.endsWith('/connection')), ['openpiste/1/apparatus/clock']);
  });

  await t.test('without a certificate the broker refuses', async () => {
    const answer = await new Promise((resolve) => {
      const s = tls.connect({ port: d.port, host: 'localhost', ca: d.ca });
      s.on('error', (e) => resolve(e.message)).on('close', () => resolve('closed'));
      s.on('secureConnect', () => setTimeout(() => resolve('open'), 1500));
    });
    assert.notEqual(answer, 'open');
  });

  await t.test('every answer names the key it is for', () => {
    assert.equal(box.answer.key_fingerprint, fingerprint(box.key));
  });

  await t.test('the same request once more gets the same certificate, and no alert', async () => {
    const again = await d.send(box.message);
    assert.equal(again.cert, box.cert);
    assert.equal(again.ca_cert, box.answer.ca_cert);
    assert.equal(again.key_fingerprint, box.answer.key_fingerprint);
    assert.equal((await d.send({ ...box.message, role: 'remote' })).role, 'apparatus', 'the first request counts');
    assert.equal((await d.send({ ...box.message, device_id: 'copy' })).status, 'denied');
    assert.equal((await service.page('listCertificates')).filter((c) => c.device_id === 'box').length, 1);
    assert.equal((await service.page('listReusedCodes')).length, 0);
  });

  await t.test('a used code from someone else is refused and reported', async () => {
    const other = await d.newRequest({ code: box.code, device_id: 'thief' });
    assert.equal((await d.send(other.message)).reason, 'invalid_or_expired_code');
    assert.equal((await service.page('listReusedCodes')).length, 1);
  });

  await t.test('pairing again keeps the name, and revokes nothing without asking', async () => {
    const again = await d.pair(service);
    assert.match(new X509Certificate(again.cert).subject, /CN=apparatus-01/);
    for (const device of [box, again]) (await d.connect(device)).end(true);

    const [old, ...more] = await service.page('listReplacedCertificates');
    assert.equal(more.length, 0);
    assert.equal(old.device_id, 'box');
    await service.page('keepCertificate', old.id);
    assert.equal((await service.page('listReplacedCertificates')).length, 0, 'the operator kept both');

    // A third time: it can be any of the two.
    const third = await d.pair(service);
    const replaced = await service.page('listReplacedCertificates');
    assert.equal(replaced.length, 2);
    for (const { id } of replaced) assert.equal((await service.page('revokeCertificate', id)).brokerError, null);
    await until('the broker refuses the old ones', async () => await refused(d, box) && await refused(d, again));
    (await d.connect(third)).end(true);
    assert.equal((await service.page('listReplacedCertificates')).length, 0);

    // The name still belongs to this device.
    const next = await d.pair(service, { device_id: 'next' });
    assert.doesNotMatch(new X509Certificate(next.cert).subject, /CN=apparatus-01/);
  });
});

test('requests that must fail', async (t) => {
  const { d, service } = await running(t);
  const { code } = await service.page('createTicket', 'apparatus', 'x');
  const send = async (fields) => d.send((await d.newRequest({ code, ...fields })).message);

  assert.equal((await send({ role: 'remote' })).reason, 'invalid_or_expired_code');
  assert.equal((await send({ role: 'software' })).reason, 'malformed_request');
  const nonsense = await send({ csr: 'nonsense' });
  assert.equal(nonsense.reason, 'signing_failed');
  assert.ok(!('key_fingerprint' in nonsense));
  for (const fields of [{ role: 'remote' }, { role: 'software' }]) {
    const { key, message } = await d.newRequest({ code, ...fields });
    assert.equal((await d.send(message)).key_fingerprint, fingerprint(key), 'also when denied');
  }
  assert.equal(await d.send((await d.newRequest({ code, device_id: 'a/b' })).message, 800), null);
  assert.equal((await send({})).status, 'granted', 'the code is still good after all that');
});

test('a lost grant is not repeated for ever', async (t) => {
  const { d, data, service } = await running(t);
  const late = await d.pair(service, { device_id: 'late' });
  const revoked = await d.pair(service, { device_id: 'revoked' });

  const Database = require('better-sqlite3');
  const db = new Database(`${data}/authenticator.db`);
  const shift = (minutes) => db.prepare("UPDATE tier_a_tickets SET redeemed_at = datetime('now', ?) WHERE code = ?").run(`-${minutes} minutes`, late.code);
  shift(4);
  assert.equal((await d.send(late.message)).cert, late.cert);
  shift(6);
  db.close();
  assert.equal((await d.send(late.message)).reason, 'invalid_or_expired_code');

  const { id } = (await service.page('listCertificates')).find((c) => c.device_id === 'revoked');
  await service.page('revokeCertificate', id);
  assert.equal((await d.send(revoked.message)).reason, 'invalid_or_expired_code');
  assert.equal((await service.page('listReusedCodes')).length, 0, 'nobody else knew the code');
});

test('a lost grant is repeated after a restart', async (t) => {
  const { d, data, service } = await running(t);
  const box = await d.pair(service);
  await service.stop();
  await d.startActive(data);
  assert.equal((await d.send(box.message)).cert, box.cert);
});

test('the same request delivered twice at once gives one certificate', async (t) => {
  const { d, service } = await running(t);
  const { code } = await service.page('createTicket', 'apparatus', 'x');
  const { message } = await d.newRequest({ code });
  const answers = await Promise.all([d.send(message), d.send(message), d.send(message)]);
  assert.deepEqual(answers.map((a) => a.status), ['granted', 'granted', 'granted']);
  assert.equal(new Set(answers.map((a) => a.cert)).size, 1);
  assert.equal((await service.page('listCertificates')).filter((c) => c.device_id === 'box').length, 1);
  assert.equal((await service.page('listReusedCodes')).length, 0);
});

test('the same wrong code delivered twice counts once', async (t) => {
  const { d, service } = await running(t);
  const { code } = await service.page('createTicket', 'apparatus', 'x');
  const wrong = code === '000000' ? '000001' : '000000';
  const guess = async (i) => (await d.newRequest({ code: wrong, device_id: `guess${i}` })).message;
  const first = await guess(0);
  for (let i = 0; i < 12; i++) assert.equal((await d.send(first)).reason, 'invalid_or_expired_code');
  for (let i = 1; i < 9; i++) await d.send(await guess(i));
  const last = await d.newRequest({ code });
  assert.equal((await d.send(last.message)).status, 'granted', 'nine different requests: still open');
});

test('ten wrong codes cancel every open code', async (t) => {
  const { d, service } = await running(t);
  const { code } = await service.page('createTicket', 'apparatus', 'x');
  const wrong = code === '000000' ? '000001' : '000000';
  for (let i = 0; i < 10; i++) {
    assert.equal((await d.send((await d.newRequest({ code: wrong, device_id: `guess${i}` })).message)).status, 'denied');
  }
  assert.equal((await d.send((await d.newRequest({ code })).message)).reason, 'invalid_or_expired_code');
  assert.equal((await d.pair(service)).answer.status, 'granted', 'a new code works');
});

test('of two requests with one code, one is granted', async (t) => {
  const { d, service } = await running(t);
  const { code } = await service.page('createTicket', 'apparatus', 'x');
  const requests = await Promise.all(['one', 'two'].map((device_id) => d.newRequest({ code, device_id })));
  const answers = await Promise.all(requests.map((r) => d.send(r.message)));
  assert.deepEqual(answers.map((a) => a.status).sort(), ['denied', 'granted']);
});

test('revoking', async (t) => {
  const { d, data, service } = await running(t);
  const box = await d.pair(service);
  const other = await d.pair(service, { device_id: 'other' });
  (await d.connect(box)).end(true);

  const { id } = (await service.page('listCertificates')).find((c) => c.device_id === 'box');
  assert.equal((await service.page('revokeCertificate', id)).brokerError, null);
  await until('the broker refuses it', () => refused(d, box));
  (await d.connect(other)).end(true);

  // Its name is not given to another device before the broker has new rules.
  const next = await d.pair(service, { device_id: 'next' });
  assert.doesNotMatch(new X509Certificate(next.cert).subject, /CN=apparatus-01/);
  d.pushAcl(data);
  assert.ok(await refused(d, box));
});

test('no free place', async (t) => {
  const { d, data, service } = await running(t);
  const Database = require('better-sqlite3');
  const db = new Database(`${data}/authenticator.db`);
  db.prepare("UPDATE slots SET installed = 0 WHERE role = 'var'").run();
  db.close();
  const { code } = await service.page('createTicket', 'var', 'x');
  const { message } = await d.newRequest({ code, role: 'var' });
  assert.equal((await d.send(message)).reason, 'no_free_slot');
  d.pushAcl(data);
  assert.equal((await d.send(message)).status, 'granted', 'the code stayed valid');
});

test('user names and passwords for the e-scoresheet', async (t) => {
  const { d, service } = await running(t);
  const { id } = await service.page('assignCredential', 'Tablet');
  const { username, password } = await service.page('revealCredential', id);
  (await d.connect({ username, password })).end(true);
  await assert.rejects(d.connect({ username, password: `${password}x` }));
  const { url, qr } = await service.page('scoresheetLink', id);
  assert.ok(url.includes(`#u=${username}&p=`) && qr.startsWith('data:image/png'));
});
