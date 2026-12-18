import { before, describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import {
  IODEOS_ALLOWLIST_SNAPSHOT,
  IODEOS_MINISIGN_PUBLIC_KEY,
  IodeOsAllowlist,
} from '../iodeosAllowlist';
import { parseMinisignPublicKey, verifyMinisignSignature } from '../minisign';
import { verifyAttestation } from '../androidIntegrity';
import {
  createAttestation,
  createTestRoot,
  FIXTURES_DIR,
  grapheneOsParams,
  testOptions,
  type TestRoot,
} from './helpers';

const read = (name: string) =>
  fs.readFileSync(path.join(FIXTURES_DIR, name), 'utf-8');

// Real files published by iodé on 2026-12-16
const ATTESTATION_JSON = read('iodeos-attestation.json');
const ATTESTATION_MINISIG = read('iodeos-attestation.json.minisig');
const MINISIGN_PUB = read('iodeos-minisign.pub');
const IODEOS_TIMESTAMP = 1797433920;

const KEY_ID = Buffer.from('0123456789abcdef', 'hex');

/**
 * Creates a throwaway minisign key pair and a signer which produces `.minisig` files like minisign.
 */
const createMinisignKey = () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const encodedPublicKey = Buffer.concat([
    Buffer.from('Ed'),
    KEY_ID,
    raw,
  ]).toString('base64');
  const sign = (
    message: Buffer,
    {
      prehashed = true,
      trustedComment = 'timestamp:1797433986\tfile:attestation.json\thashed',
    } = {}
  ) => {
    const signed = prehashed
      ? crypto.createHash('blake2b512').update(message).digest()
      : message;
    const signature = crypto.sign(null, signed, privateKey);
    const globalSignature = crypto.sign(
      null,
      Buffer.concat([signature, Buffer.from(trustedComment)]),
      privateKey
    );
    return [
      'untrusted comment: signature from minisign secret key',
      Buffer.concat([
        Buffer.from(prehashed ? 'ED' : 'Ed'),
        KEY_ID,
        signature,
      ]).toString('base64'),
      `trusted comment: ${trustedComment}`,
      globalSignature.toString('base64'),
      '',
    ].join('\n');
  };
  return { publicKey: encodedPublicKey, sign };
};

describe('verifyMinisignSignature', () => {
  it('verifies the real list signed by iodé and returns the trusted comment', () => {
    const comment = verifyMinisignSignature({
      message: Buffer.from(ATTESTATION_JSON),
      signature: ATTESTATION_MINISIG,
      publicKey: MINISIGN_PUB,
    });
    assert.equal(
      comment,
      'timestamp:1797433986\tfile:attestation.json\thashed'
    );
  });

  it('pins the minisign public key published by iodé', () => {
    assert.equal(
      parseMinisignPublicKey(MINISIGN_PUB).keyId,
      '2AFE61744C9B190C'
    );
    assert.equal(
      parseMinisignPublicKey(IODEOS_MINISIGN_PUBLIC_KEY).keyId,
      '2AFE61744C9B190C'
    );
    assert.equal(
      MINISIGN_PUB.trim().split('\n')[1],
      IODEOS_MINISIGN_PUBLIC_KEY
    );
  });

  it('rejects a tampered message', () => {
    assert.throws(
      () =>
        verifyMinisignSignature({
          message: Buffer.from(ATTESTATION_JSON.replace('05f8', '05f9')),
          signature: ATTESTATION_MINISIG,
          publicKey: MINISIGN_PUB,
        }),
      /Invalid minisign signature$/
    );
  });

  it('rejects a tampered trusted comment', () => {
    assert.throws(
      () =>
        verifyMinisignSignature({
          message: Buffer.from(ATTESTATION_JSON),
          signature: ATTESTATION_MINISIG.replace(
            'timestamp:1797433986',
            'timestamp:1797433987'
          ),
          publicKey: MINISIGN_PUB,
        }),
      /Invalid minisign trusted comment signature/
    );
  });

  it('rejects a signature made by another key', () => {
    const other = createMinisignKey();
    assert.throws(
      () =>
        verifyMinisignSignature({
          message: Buffer.from(ATTESTATION_JSON),
          signature: other.sign(Buffer.from(ATTESTATION_JSON)),
          publicKey: MINISIGN_PUB,
        }),
      /made by another key: EFCDAB8967452301/
    );
  });

  it('verifies prehashed and legacy signatures', () => {
    const key = createMinisignKey();
    const message = Buffer.from('message');
    for (const prehashed of [true, false]) {
      assert.equal(
        verifyMinisignSignature({
          message,
          signature: key.sign(message, {
            prehashed,
            trustedComment: 'comment',
          }),
          publicKey: key.publicKey,
        }),
        'comment'
      );
    }
  });

  it('rejects malformed signature files and keys', () => {
    const key = createMinisignKey();
    const message = Buffer.from('message');
    const lines = key.sign(message).split('\n');
    const malformed = [
      lines.slice(1).join('\n'),
      [lines[0], lines[1], 'comment', lines[3]].join('\n'),
      [lines[0], 'not base64!', lines[2], lines[3]].join('\n'),
      [...lines.slice(0, 4), 'extra'].join('\n'),
    ];
    for (const signature of malformed) {
      assert.throws(
        () =>
          verifyMinisignSignature({
            message,
            signature,
            publicKey: key.publicKey,
          }),
        /Invalid minisign/
      );
    }
    assert.throws(
      () => parseMinisignPublicKey('RWQMGZtM'),
      /Invalid minisign public key/
    );
  });
});

describe('IodeOsAllowlist', () => {
  it('uses the bundled snapshot until a signed list is applied', () => {
    const allowlist = new IodeOsAllowlist();
    assert.equal(allowlist.getTimestamp(), 0);
    assert.equal(allowlist.getKeys().size, 17);
  });

  it('bundles the keys of the real signed list', () => {
    const allowlist = new IodeOsAllowlist();
    allowlist.apply(ATTESTATION_JSON, ATTESTATION_MINISIG);
    assert.equal(allowlist.getTimestamp(), IODEOS_TIMESTAMP);
    assert.deepEqual(
      [...allowlist.getKeys()].sort(),
      [...IODEOS_ALLOWLIST_SNAPSHOT.verifiedBootKeys].sort()
    );
  });

  it('rejects a downgrade to an older signed list', () => {
    const key = createMinisignKey();
    const allowlist = new IodeOsAllowlist({ publicKey: key.publicKey });
    const newer = JSON.stringify({
      verifiedBootKeys: ['AB'.repeat(32)],
      timestamp: 2,
    });
    const older = JSON.stringify({
      verifiedBootKeys: ['cd'.repeat(32)],
      timestamp: 1,
    });
    allowlist.apply(newer, key.sign(Buffer.from(newer)));
    assert.deepEqual([...allowlist.getKeys()], ['ab'.repeat(32)]);
    assert.throws(
      () => allowlist.apply(older, key.sign(Buffer.from(older))),
      /iodéOS attestation keys downgrade detected: 1 < 2/
    );
    assert.deepEqual([...allowlist.getKeys()], ['ab'.repeat(32)]);
  });

  it('rejects a list which is not signed by the pinned iodé key and keeps the current list', () => {
    const key = createMinisignKey();
    const allowlist = new IodeOsAllowlist();
    const json = JSON.stringify({
      verifiedBootKeys: ['ab'.repeat(32)],
      timestamp: IODEOS_TIMESTAMP + 1,
    });
    assert.throws(
      () => allowlist.apply(json, key.sign(Buffer.from(json))),
      /another key/
    );
    assert.equal(allowlist.getTimestamp(), 0);
  });

  it('rejects a signed list with an invalid schema', () => {
    const key = createMinisignKey();
    const allowlist = new IodeOsAllowlist({ publicKey: key.publicKey });
    const json = JSON.stringify({
      verifiedBootKeys: ['not a key'],
      timestamp: 1,
    });
    assert.throws(
      () => allowlist.apply(json, key.sign(Buffer.from(json))),
      /Invalid iodéOS attestation keys file/
    );
  });

  it('downloads the signed list and persists it in the cache file', async () => {
    const responses: Record<string, string> = {
      'https://test/attestation.json': ATTESTATION_JSON,
      'https://test/attestation.json.minisig': ATTESTATION_MINISIG,
    };
    const fetchFn = (async (url: string) =>
      new Response(responses[url] ?? '', {
        status: responses[url] ? 200 : 404,
      })) as typeof fetch;
    const cacheFile = path.join(
      fs.mkdtempSync(path.join(os.tmpdir(), 'iodeos-')),
      'cache.json'
    );
    const allowlist = new IodeOsAllowlist({
      attestationUrl: 'https://test/attestation.json',
      signatureUrl: 'https://test/attestation.json.minisig',
      cacheFile,
      fetchFn,
    });
    await allowlist.refresh();
    assert.equal(allowlist.getTimestamp(), IODEOS_TIMESTAMP);
    // A new instance starts from the verified cache
    assert.equal(
      new IodeOsAllowlist({ cacheFile }).getTimestamp(),
      IODEOS_TIMESTAMP
    );
  });

  it('keeps the current list when the download fails', async () => {
    const allowlist = new IodeOsAllowlist({
      fetchFn: (async () => new Response('', { status: 503 })) as typeof fetch,
    });
    await assert.rejects(allowlist.refresh(), /503/);
    assert.equal(allowlist.getTimestamp(), 0);
    assert.equal(allowlist.getKeys().size, 17);
  });
});

describe('verifyAttestation with iodéOS', () => {
  // Pixel 7, 7a and 7 Pro running iodéOS
  const IODEOS_BOOT_KEY =
    '05f85879b594d19e05729e5e64987a13630fe52bf5bd70dae123787482093a3c';
  let root: TestRoot;

  before(async () => {
    root = await createTestRoot();
  });

  it('accepts a locked device running iodéOS with a key of the signed list', async () => {
    const { encoded } = await createAttestation(
      root,
      grapheneOsParams({ verifiedBootKey: IODEOS_BOOT_KEY })
    );
    const result = await verifyAttestation(
      encoded,
      testOptions(root, {
        iodeOsBootKeys: new Set(IODEOS_ALLOWLIST_SNAPSHOT.verifiedBootKeys),
      })
    );
    assert.equal(result.os, 'iodeos');
  });

  it('rejects iodéOS when its keys are not allowed', async () => {
    const { encoded } = await createAttestation(
      root,
      grapheneOsParams({ verifiedBootKey: IODEOS_BOOT_KEY })
    );
    await assert.rejects(
      verifyAttestation(encoded, testOptions(root)),
      /Verified boot key is not allowed/
    );
  });

  it('rejects iodéOS without an attest key', async () => {
    const { encoded } = await createAttestation(
      root,
      grapheneOsParams({ verifiedBootKey: IODEOS_BOOT_KEY }),
      { attestKey: null }
    );
    await assert.rejects(
      verifyAttestation(
        encoded,
        testOptions(root, { iodeOsBootKeys: new Set([IODEOS_BOOT_KEY]) })
      ),
      /An attest key is required/
    );
  });

  it('keeps GrapheneOS first when a key is in both lists', async () => {
    const { encoded } = await createAttestation(root, grapheneOsParams());
    const grapheneOsKey = grapheneOsParams().verifiedBootKey.toLowerCase();
    const result = await verifyAttestation(
      encoded,
      testOptions(root, { iodeOsBootKeys: new Set([grapheneOsKey]) })
    );
    assert.equal(result.os, 'grapheneos');
  });
});
