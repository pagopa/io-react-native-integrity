import * as fs from 'fs';

import { parseAttestationKeysFile } from './grapheneosAllowlist';
import { parseMinisignPublicKey, verifyMinisignSignature } from './minisign';

/**
 * Official list of the iodéOS verified boot key fingerprints, signed by iodé with the minisign key which
 * signs the iodéOS builds. It lists the devices which accept a custom AVB key for bootloader relocking.
 * {@link https://gitlab.iode.tech/ota/ota/-/tree/master/signing}
 */
export const IODEOS_ATTESTATION_URL =
  'https://gitlab.iode.tech/ota/ota/-/raw/master/signing/attestation.json';
export const IODEOS_ATTESTATION_SIGNATURE_URL =
  'https://gitlab.iode.tech/ota/ota/-/raw/master/signing/attestation.json.minisig';

/**
 * Pinned iodéOS minisign public key (key id 2AFE61744C9B190C), published at
 * https://gitlab.iode.tech/ota/ota/-/raw/master/signing/minisign.pub (verified on 2026-12-16).
 * It is the key which signs the iodéOS builds, and it is itself signed with the OpenPGP key of
 * dev@iode.tech (81A6 FE97 DDC0 DFC5 0342 C432 6BF1 062F FC04 ED1A) in `minisign.pub.sig`, as described
 * in https://iode.tech/documentation/installation/. This value must be updated after verifying a new key.
 */
export const IODEOS_MINISIGN_PUBLIC_KEY =
  'RWQMGZtMdGH+KhhnUJTd9IawoR5sKNvIiqyF/ffU2g8TD6r4FnhPLOjK';

/**
 * Snapshot of the iodéOS verified boot key fingerprints published on 2026-12-16 (timestamp 1797433920),
 * checked against the official fastboot packages of the 26 relockable devices audited on 2026-12-14/16.
 * It is only used as initial 'last known good' list until the signed list is downloaded and verified,
 * its timestamp is 0 so that any signed list replaces it.
 */
export const IODEOS_ALLOWLIST_SNAPSHOT = {
  timestamp: 0,
  verifiedBootKeys: [
    '05f85879b594d19e05729e5e64987a13630fe52bf5bd70dae123787482093a3c', // Pixel 7, 7a, 7 Pro
    '0ad3a51fcc54cff6b660e5898d5ee9008d3f51aa0311a68872413c8689484e31', // Pixel 4
    '0d7a7687b8765ad0c363bd2a717b9df4a80640093ae2f73dfaba51a003bf53e7', // Pixel 10, 10a, 10 Pro, 10 Pro XL
    '0eb86a41fc84f6baad5797387748eb89e6876b22cd1ec8670e6aa625104e843f', // moto g42
    '14f54fd21859936cc8b8eeb6bf64a34114daaaf93e1be94c02eb744c1f60e95b', // SHIFTphone 8
    '33b29752910008d03c544e8af36c13868b40aac1e9168bb52d8069a2caedb53d', // Pixel 9, 9a, 9 Pro, 9 Pro XL
    '385e42ecf1bbe42b63d2f4a6424d17622d35392e6d760f7af663bf4885561430', // Pixel 3
    '4f41ac660ff96d722adfda083750da32bbd4dbbbb96eb6904cbd094be7577d7c', // Fairphone 5
    '6817191dd338e7a113e8f19c09c5729d61d4ff61c416690ed1922a899f8bc856', // moto g52
    '7e1085c7580d916a44e213c647381e79f6c8bdc844901c9aac9f1f4975a0cea7', // Pixel 4a
    '833fa6950038e15213fea1a4acb356d963f88aa148b9f1860a68c1a1272992a5', // Fairphone 4
    '84458722b6e381871deb3b1fc303e7f2b477c95c1e77db651d8025ad3d4c517a', // Pixel 6, 6a, 6 Pro
    'b7ae0c44374f4e794edd18d4a18782eb5dac386ede71feb43cc1f721e650b870', // Pixel 4a (5G), 5
    'c4f18977a18bb05e917135c520e67ae1205194818e458d64bb0328c402a0bab2', // moto g32
    'c7bc39d31150927d919145a8a9d153300be75253061afb0cd03e0644ce504018', // Pixel 8, 8a, 8 Pro
    'e66cd00d637be4ce39a1f0e52b05e36bcc889bf81da059b79a3ae3c7950f3713', // Fairphone 6
    'ec37f5ec8403281727de64b0f01bdf62c2214b5de598fcaa2ac125cf3fed510d', // SHIFT6mq
  ],
};

export interface IodeOsAllowlistOptions {
  attestationUrl?: string;
  /** Optional file used to persist the last verified list and signature across restarts. */
  cacheFile?: string;
  fetchFn?: typeof fetch;
  /** The minisign public key of iodé, {@link IODEOS_MINISIGN_PUBLIC_KEY} by default. */
  publicKey?: string;
  signatureUrl?: string;
  timeoutMs?: number;
}

/**
 * Provider of the allowed iodéOS verified boot keys, with the same rules as the GrapheneOS allowlist.
 * The list is downloaded from {@link IODEOS_ATTESTATION_URL} and accepted only if:
 * - its minisign signature (and the one of its trusted comment) has been made by the pinned iodé key;
 * - its timestamp is not older than the last accepted one, to protect against downgrade attacks.
 * On any failure the last accepted list is kept, it never fails open.
 */
export class IodeOsAllowlist {
  private keys: ReadonlySet<string> = new Set(
    IODEOS_ALLOWLIST_SNAPSHOT.verifiedBootKeys
  );
  private timestamp = IODEOS_ALLOWLIST_SNAPSHOT.timestamp;

  constructor(private readonly options: IodeOsAllowlistOptions = {}) {
    this.loadCache();
  }

  /**
   * Verifies and applies a signed list.
   * @param json - The content of attestation.json.
   * @param signature - The content of attestation.json.minisig.
   * @throws {Error} - If the signature is invalid, the file is malformed or older than the accepted one.
   */
  apply(json: string, signature: string) {
    verifyMinisignSignature({
      message: Buffer.from(json, 'utf-8'),
      publicKey: parseMinisignPublicKey(
        this.options.publicKey ?? IODEOS_MINISIGN_PUBLIC_KEY
      ),
      signature,
    });
    const file = parseAttestationKeysFile(json, 'iodéOS');
    if (file.timestamp < this.timestamp) {
      throw new Error(
        `iodéOS attestation keys downgrade detected: ${file.timestamp} < ${this.timestamp}`
      );
    }
    this.keys = new Set(file.verifiedBootKeys);
    this.timestamp = file.timestamp;
  }

  /**
   * @returns the allowed verified boot keys, lowercase hex encoded.
   */
  getKeys(): ReadonlySet<string> {
    return this.keys;
  }

  /**
   * @returns the timestamp of the accepted list, 0 for the bundled snapshot.
   */
  getTimestamp(): number {
    return this.timestamp;
  }

  /**
   * Downloads, verifies and applies the signed list.
   * @throws {Error} - If the download or the verification fails, the current list is kept.
   */
  async refresh() {
    const fetchFn = this.options.fetchFn ?? fetch;
    const download = async (url: string) => {
      const res = await fetchFn(url, {
        signal: AbortSignal.timeout(this.options.timeoutMs ?? 10000),
      });
      if (!res.ok) throw new Error(`Failed to fetch ${url}: ${res.status}`);
      return res.text();
    };
    const [json, signature] = await Promise.all([
      download(this.options.attestationUrl ?? IODEOS_ATTESTATION_URL),
      download(this.options.signatureUrl ?? IODEOS_ATTESTATION_SIGNATURE_URL),
    ]);
    this.apply(json, signature);
    this.saveCache(json, signature);
  }

  /**
   * Refreshes the list now and then periodically, logging failures.
   * @param intervalMs - The refresh interval, 24 hours by default.
   * @returns the interval timer.
   */
  startAutoRefresh(intervalMs = 24 * 60 * 60 * 1000) {
    const refresh = () =>
      this.refresh().catch((e) =>
        console.warn(
          `[iodéOS allowlist] refresh failed, keeping the list with timestamp ${this.timestamp}: ${e}`
        )
      );
    refresh();
    return setInterval(refresh, intervalMs).unref();
  }

  private loadCache() {
    const { cacheFile } = this.options;
    if (!cacheFile || !fs.existsSync(cacheFile)) return;
    try {
      const { json, signature } = JSON.parse(
        fs.readFileSync(cacheFile, 'utf-8')
      );
      this.apply(json, signature);
    } catch (e) {
      console.warn(`[iodéOS allowlist] ignoring invalid cache: ${e}`);
    }
  }

  private saveCache(json: string, signature: string) {
    const { cacheFile } = this.options;
    if (!cacheFile) return;
    fs.writeFileSync(cacheFile, JSON.stringify({ json, signature }));
  }
}
