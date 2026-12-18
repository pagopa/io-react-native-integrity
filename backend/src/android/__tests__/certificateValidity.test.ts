import { describe, it, mock } from 'node:test';
import * as assert from 'node:assert/strict';
import {
  getGoogleRootPublicKeys,
  verifyAttestation,
} from '../androidIntegrity';
import { readPemChainFixture } from './helpers';

// Pixel 6 running iodéOS: StrongBox, factory provisioned key, old Google RSA root certificate
// (serial e8fa196314d2fa18, expired on 2026-05-24, same key of the current RSA root certificates)
const PIXEL6 = 'google-oriole-iodeos-sb-factory-expired-root.pem';
const PIXEL6_BOOT_KEY =
  '84458722b6e381871deb3b1fc303e7f2b477c95c1e77db651d8025ad3d4c517a';

const options = (now: string) => ({
  challenge: '1797580861.VwFSDuADMeheCzafDrJlgw.SvFNC74oi-8PaQIWA4sP_g',
  packageNames: ['it.capptests.itwattauditor'],
  signatureDigests: [
    '477cf555b636125b7bdaf126b694f3b990fdc4f8ae5247fdd29296becd160053',
  ],
  // The verified boot key of the self-signed OS is allowed directly, to check the certificate dates only
  trustedSelfSignedBootKeys: new Set([PIXEL6_BOOT_KEY]),
  rootPublicKeys: getGoogleRootPublicKeys(),
  getCrl: async () => ({ entries: {} }),
  now: new Date(now),
});

describe('validity of the certificates', () => {
  it('accepts a real chain with the expired Google RSA root certificate and logs it', async () => {
    const warn = mock.method(console, 'warn', () => {});
    try {
      const result = await verifyAttestation(
        readPemChainFixture(PIXEL6),
        options('2026-12-18T07:56:03.845Z')
      );
      assert.equal(result.record.rootOfTrust?.verifiedBootKey, PIXEL6_BOOT_KEY);
      assert.ok(result.attestKeyPublicKey);
      assert.equal(warn.mock.callCount(), 1);
      assert.match(
        String(warn.mock.calls[0]?.arguments[0]),
        /root certificate not valid at .* accepted as it is trusted by its public key/
      );
    } finally {
      warn.mock.restore();
    }
  });

  it('rejects expired intermediate certificates', async () => {
    const warn = mock.method(console, 'warn', () => {});
    try {
      await assert.rejects(
        verifyAttestation(
          readPemChainFixture(PIXEL6),
          options('2031-01-01T00:00:00Z')
        ),
        /Intermediate certificates expired or not yet valid/
      );
    } finally {
      warn.mock.restore();
    }
  });
});
