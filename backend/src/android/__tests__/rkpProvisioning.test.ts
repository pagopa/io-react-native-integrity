import { describe, it, mock } from 'node:test';
import * as assert from 'node:assert/strict';
import { X509Certificate } from 'crypto';
import { verifyAttestation } from '../androidIntegrity';
import {
  checkRkpConsistency,
  decodeCbor,
  isRkpChain,
  parseProvisioningInfo,
  readProvisioningInfo,
} from '../rkpProvisioning';
import { readFixture, readPemChainFixture } from './helpers';

const readChain = (name: string) =>
  (
    readFixture(name).match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g
    ) ?? []
  ).map((pem) => new X509Certificate(pem));

const cbor = (hex: string) => decodeCbor(Buffer.from(hex, 'hex'));

/**
 * Real registration chains exported by ITW Att Auditor, with the challenge and the date of the registration.
 */
const REAL_CHAINS = {
  // Fairphone 6 running /e/OS 4.5.1: TEE, RKP, NOT_APPROVED
  fp6: {
    fixture: 'fairphone-fp6-eos-tee-ec-rkp.pem',
    challenge: '1795802993.poIB9IvVqQYgwZjlpxS5Ng.itLrR1aQvKuVF8OW-R5nNQ',
    date: '2026-11-27T18:04:55.296Z',
  },
  // Pixel 9 Pro XL running the stock OS: StrongBox, RKP, APPROVED
  komodo: {
    fixture: 'google-komodo-sb-ec-rkp-approved.pem',
    challenge: '1795364960.c9BCavsb7ulXPu-iexQA0w.IRRCrPZ0ejz7anBr0LpPdQ',
    date: '2026-11-22T16:24:24.655Z',
  },
  // Xiaomi Mi 9T Pro running Evolution X: Keymaster 4.1 record signed by a key issued by RKP
  mi9t: {
    fixture: 'xiaomi-raphael-evolutionx-km41-rkp-forged.pem',
    challenge: '1797411623.AV1sRxUEQa41mqq9JnEmUQ.mNlggVbwKj2_V2iPUyMdMA',
    date: '2026-12-16T08:55:25.760Z',
  },
  // moto g71 5G running the stock OS: TEE, factory provisioned key, RSA root
  motoG71: {
    fixture: 'motorola-g71-tee-rsa-factory.pem',
    challenge: '1795131388.SlvysUYQcqz9I0JS8mferQ.zYdwfnbb6UBTvLtlanfbmQ',
    date: '2026-11-19T23:31:30.328Z',
  },
};

const verify = (device: keyof typeof REAL_CHAINS) =>
  verifyAttestation(readPemChainFixture(REAL_CHAINS[device].fixture), {
    challenge: REAL_CHAINS[device].challenge,
    packageNames: ['it.capptests.itwattauditor'],
    signatureDigests: [
      '477cf555b636125b7bdaf126b694f3b990fdc4f8ae5247fdd29296becd160053',
    ],
    trustedSelfSignedBootKeys: new Set(),
    getCrl: async () => ({ entries: {} }),
    now: new Date(REAL_CHAINS[device].date),
  });

describe('decodeCbor', () => {
  it('decodes integers, strings, arrays, maps and simple values', () => {
    assert.equal(cbor('17'), 23);
    assert.equal(cbor('190100'), 256);
    assert.equal(cbor('3863'), -100);
    assert.equal(cbor('43010203'), '010203');
    assert.equal(cbor('6449455446'), 'IETF');
    assert.equal(cbor('f5'), true);
    assert.deepEqual(cbor('83010203'), [1, 2, 3]);
    assert.deepEqual(cbor('a16161a1016162'), { a: { '1': 'b' } });
  });

  it('rejects malformed or unsupported data', () => {
    assert.throws(() => cbor(''), /Truncated/);
    assert.throws(() => cbor('0101'), /Trailing bytes/);
    assert.throws(() => cbor('9f01ff'), /Unsupported CBOR length/);
    assert.throws(() => cbor('c101'), /Unsupported CBOR tag/);
    assert.throws(() => cbor('1bffffffffffffffff'), /too large/);
    assert.throws(() => cbor('81'.repeat(10) + '01'), /nested too deeply/);
  });
});

describe('parseProvisioningInfo', () => {
  it('reads the manufacturer and the build status', () => {
    // {1: 32, 3: "Fairphone", 5: {1: "NOT_APPROVED"}}
    assert.deepEqual(
      parseProvisioningInfo(
        Buffer.from(
          'a301182003694661697270686f6e6505a1016c4e4f545f415050524f564544',
          'hex'
        )
      ),
      {
        buildStatus: 'NOT_APPROVED',
        certsIssued: 32,
        manufacturer: 'Fairphone',
        provisionedVerifiedBootState: undefined,
      }
    );
  });

  it('rejects a value which is not a map', () => {
    assert.throws(
      () => parseProvisioningInfo(Buffer.from('83010203', 'hex')),
      /not a CBOR map/
    );
  });

  it('reads the provisioning information of the real chains', () => {
    assert.deepEqual(
      readProvisioningInfo(readChain(REAL_CHAINS.mi9t.fixture)),
      {
        buildStatus: 'NOT_APPROVED',
        certsIssued: 64,
        manufacturer: 'Xiaomi',
        provisionedVerifiedBootState: 'orange',
      }
    );
    assert.equal(
      readProvisioningInfo(readChain(REAL_CHAINS.komodo.fixture))?.buildStatus,
      'APPROVED'
    );
    const motoG71 = readChain(REAL_CHAINS.motoG71.fixture);
    assert.equal(readProvisioningInfo(motoG71), undefined);
    assert.equal(isRkpChain(motoG71, undefined), false);
    assert.equal(
      isRkpChain(readChain(REAL_CHAINS.fp6.fixture), undefined),
      true
    );
  });
});

describe('checkRkpConsistency', () => {
  const forged = {
    buildStatus: 'NOT_APPROVED',
    manufacturer: 'Xiaomi',
    provisionedVerifiedBootState: 'orange',
  };

  it('rejects a Keymaster record in a chain issued by RKP, also of the attest key', () => {
    assert.equal(
      checkRkpConsistency({
        attestationVersions: [300, 4],
        provisioningInfo: undefined,
        rkp: true,
        verifiedBootState: 0,
      })?.check,
      'keymaster_record_in_rkp_chain'
    );
  });

  it('rejects a verified boot state different from the provisioned one', () => {
    assert.deepEqual(
      checkRkpConsistency({
        attestationVersions: [300],
        provisioningInfo: forged,
        rkp: true,
        verifiedBootState: 0,
      }),
      {
        check: 'provisioned_boot_state_mismatch',
        reason:
          'Verified boot state green, but the Remote Key Provisioning servers recorded orange when the key was provisioned.',
      }
    );
  });

  it('accepts a factory provisioned Keymaster key and consistent or unknown provisioned states', () => {
    const base = {
      attestationVersions: [300],
      provisioningInfo: undefined,
      rkp: true,
      verifiedBootState: 0,
    };
    assert.equal(
      checkRkpConsistency({ ...base, attestationVersions: [3], rkp: false }),
      undefined
    );
    assert.equal(
      checkRkpConsistency({
        ...base,
        provisioningInfo: { ...forged, provisionedVerifiedBootState: 'ORANGE' },
        verifiedBootState: 2,
      }),
      undefined
    );
    assert.equal(
      checkRkpConsistency({
        ...base,
        provisioningInfo: { buildStatus: 'NOT_APPROVED' },
      }),
      undefined
    );
  });
});

describe('verifyAttestation with real chains', () => {
  it('rejects the attestation forged with a key issued by RKP (Xiaomi Mi 9T Pro, Evolution X)', async () => {
    await assert.rejects(
      verify('mi9t'),
      /Keymaster attestation record \(attestation version 4\) in a chain issued by the Remote Key Provisioning servers/
    );
  });

  it('accepts a verified OS not approved by RKP and logs it (Fairphone 6, /e/OS)', async () => {
    const warn = mock.method(console, 'warn', () => {});
    try {
      const result = await verify('fp6');
      assert.equal(result.os, 'stock');
      assert.equal(warn.mock.callCount(), 1);
      assert.match(
        String(warn.mock.calls[0]?.arguments[0]),
        /build NOT_APPROVED by the RKP servers \(manufacturer Fairphone, verified boot key 9ba0f20d/
      );
    } finally {
      warn.mock.restore();
    }
  });

  for (const [name, device] of [
    ['an approved stock build (Pixel 9 Pro XL)', 'komodo'],
    ['a factory provisioned stock device (moto g71 5G)', 'motoG71'],
  ] as const) {
    it(`accepts ${name} without warnings`, async () => {
      const warn = mock.method(console, 'warn', () => {});
      try {
        const result = await verify(device);
        assert.equal(result.os, 'stock');
        assert.equal(warn.mock.callCount(), 0);
      } finally {
        warn.mock.restore();
      }
    });
  }
});
