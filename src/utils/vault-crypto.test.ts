import test from 'node:test';
import assert from 'node:assert/strict';
import {
  base64ToBytes,
  bytesToBase64,
  createVaultPayload,
  randomBytes,
  unlockWithPassphrase,
  unwrapDekWithPrf,
  VaultCryptoError,
  wrapDekWithPrf,
} from './vault-crypto';

const FAST_ITERATIONS = 1_000;

test('passphrase wrapping round-trips the DEK and never exposes the passphrase', async () => {
  const payload = await createVaultPayload('correct horse battery staple', FAST_ITERATIONS);
  assert.equal(base64ToBytes(payload.dek).length, 32);
  assert.equal(base64ToBytes(payload.salt).length, 16);
  assert.equal(base64ToBytes(payload.wrappedDek).length, 12 + 32 + 16);
  assert.ok(!JSON.stringify(payload).includes('correct horse'));
  assert.equal(await unlockWithPassphrase('correct horse battery staple', payload), payload.dek);
});

test('wrong passphrase or tampered wrapper is rejected', async () => {
  const payload = await createVaultPayload('secret-one', FAST_ITERATIONS);
  await assert.rejects(unlockWithPassphrase('secret-two', payload), VaultCryptoError);
  const tampered = base64ToBytes(payload.wrappedDek);
  tampered[20] ^= 1;
  await assert.rejects(unlockWithPassphrase('secret-one', { ...payload, wrappedDek: bytesToBase64(tampered) }), VaultCryptoError);
  await assert.rejects(unlockWithPassphrase('', payload), /passphrase/);
});

test('PRF wrapping round-trips and binds to the PRF output', async () => {
  const dek = bytesToBase64(randomBytes(32));
  const prfSalt = randomBytes(32);
  const output = randomBytes(32).buffer;
  const record = { id: 'cred', prfSalt: bytesToBase64(prfSalt), wrappedDek: await wrapDekWithPrf(dek, output, prfSalt) };
  assert.equal(await unwrapDekWithPrf(record, output), dek);
  await assert.rejects(unwrapDekWithPrf(record, randomBytes(32).buffer), VaultCryptoError);
});

test('base64 helpers accept url-safe input', () => {
  const bytes = new Uint8Array([251, 255, 0, 1]);
  assert.deepEqual(base64ToBytes(bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')), bytes);
  assert.throws(() => base64ToBytes('!!!'), VaultCryptoError);
});
