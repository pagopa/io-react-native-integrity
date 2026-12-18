import { describe, it, mock } from 'node:test';
import * as assert from 'node:assert/strict';
import * as crypto from 'crypto';
import {
  getGoogleRootPublicKeys,
  verifyAttestation,
} from '../androidIntegrity';
import { GRAPHENEOS_ALLOWLIST_SNAPSHOT } from '../grapheneosAllowlist';
import { IODEOS_ALLOWLIST_SNAPSHOT } from '../iodeosAllowlist';
import { readPemChainFixture } from './helpers';

// Real chains exported by the ITW Att Auditor test app on a Pixel 8 running iodéOS with a locked
// bootloader (StrongBox, RKP, app attest key)
const REGISTRATION = {
  chain: 'google-shiba-iodeos-sb-rkp-register.pem',
  challenge: '1797581344.GFHOSIcPHWwSiJY26Rboig.Ystb8gAyGbTMp-fXQbqs1Q',
  date: '2026-12-18T08:04:06.207Z',
};
const ASSERTION = {
  chain: 'google-shiba-iodeos-sb-rkp-assert.pem',
  clientData:
    '{"challenge":"1797581348.4qR5ZQvDlM96XDdE1tu4Yw.Ps59lFqme0SXuD87UF5WzQ","purpose":"itwattauditor-assertion","timestamp":"2026-12-18T08:04:09.643Z"}',
  date: '2026-12-18T08:04:11.491Z',
};

const options = (overrides: Record<string, unknown> = {}) => ({
  challenge: REGISTRATION.challenge,
  packageNames: ['it.capptests.itwattauditor'],
  signatureDigests: [
    '477cf555b636125b7bdaf126b694f3b990fdc4f8ae5247fdd29296becd160053',
  ],
  trustedSelfSignedBootKeys: new Set(
    GRAPHENEOS_ALLOWLIST_SNAPSHOT.verifiedBootKeys
  ),
  iodeOsBootKeys: new Set(IODEOS_ALLOWLIST_SNAPSHOT.verifiedBootKeys),
  rootPublicKeys: getGoogleRootPublicKeys(),
  getCrl: async () => ({ entries: {} }),
  now: new Date(REGISTRATION.date),
  ...overrides,
});

describe('real iodéOS key attestations (Pixel 8)', () => {
  it('registers the device as iodeos and returns its attest key', async () => {
    const result = await verifyAttestation(
      readPemChainFixture(REGISTRATION.chain),
      options()
    );
    assert.equal(result.os, 'iodeos');
    assert.equal(
      result.record.rootOfTrust?.verifiedBootKey,
      'c7bc39d31150927d919145a8a9d153300be75253061afb0cd03e0644ce504018'
    );
    assert.ok(result.attestKeyPublicKey);
  });

  it('rejects the device when the iodéOS keys are not allowed', async () => {
    await assert.rejects(
      verifyAttestation(
        readPemChainFixture(REGISTRATION.chain),
        options({ iodeOsBootKeys: new Set() })
      ),
      /Verified boot key is not allowed/
    );
  });

  it('accepts the fresh key attestation of the assertion, signed by the registered attest key', async () => {
    const registration = await verifyAttestation(
      readPemChainFixture(REGISTRATION.chain),
      options()
    );
    const requestHash = crypto
      .createHash('sha256')
      .update(ASSERTION.clientData)
      .digest('hex');
    const result = await verifyAttestation(
      readPemChainFixture(ASSERTION.chain),
      options({
        challenge: requestHash,
        now: new Date(ASSERTION.date),
        pinnedAttestKey: registration.attestKeyPublicKey,
      })
    );
    assert.equal(result.os, 'iodeos');
  });
});

describe('real iodéOS key attestations with a factory provisioned key (Pixel 6 and 6a)', () => {
  const devices = [
    [
      'Pixel 6',
      'google-oriole-iodeos-sb-factory-expired-root.pem',
      '1797580861.VwFSDuADMeheCzafDrJlgw.SvFNC74oi-8PaQIWA4sP_g',
      '2026-12-18T07:56:03.845Z',
    ],
    [
      'Pixel 6a',
      'google-bluejay-iodeos-sb-factory-expired-root.pem',
      '1797581228.X532D-Ki6-ZJGtIurKgYrQ.93uou86uAAhdIW8XO9QOPQ',
      '2026-12-18T08:02:08.768Z',
    ],
  ] as const;

  for (const [name, chain, challenge, date] of devices) {
    it(`registers the ${name} as iodeos, with the old Google RSA root certificate`, async () => {
      const warn = mock.method(console, 'warn', () => {});
      try {
        const result = await verifyAttestation(
          readPemChainFixture(chain),
          options({ challenge, now: new Date(date) })
        );
        assert.equal(result.os, 'iodeos');
        assert.equal(
          result.record.rootOfTrust?.verifiedBootKey,
          '84458722b6e381871deb3b1fc303e7f2b477c95c1e77db651d8025ad3d4c517a'
        );
        assert.ok(result.attestKeyPublicKey);
      } finally {
        warn.mock.restore();
      }
    });
  }
});
