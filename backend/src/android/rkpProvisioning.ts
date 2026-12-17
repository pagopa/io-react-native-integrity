import * as asn1js from 'asn1js';
import { X509Certificate } from 'crypto';
import * as pkijs from 'pkijs';

/**
 * OID of the provisioning information extension, added by the Google Remote Key Provisioning (RKP)
 * servers to the certificate they issue to the device (subject 'O=TEE' or 'O=StrongBox').
 * https://developer.android.com/privacy-and-security/security-key-attestation
 */
export const PROVISIONING_INFO_OID = '1.3.6.1.4.1.11129.2.1.30';

/**
 * The first attestation version of KeyMint: the Remote Key Provisioning HAL requires KeyMint, so a
 * Keymaster record (attestation version 1-4) can't be signed by a key issued by the RKP servers.
 */
const FIRST_KEYMINT_ATTESTATION_VERSION = 100;

const MAX_CBOR_DEPTH = 8;

/** A CBOR value, as decoded by {@link decodeCbor}: byte strings are lowercase hex encoded. */
export type CborValue =
  | boolean
  | CborValue[]
  | null
  | number
  | string
  | undefined
  | { [key: string]: CborValue };

/**
 * Decodes the subset of CBOR (RFC 8949) used by the provisioning information extension: integers,
 * byte and text strings, arrays, maps and simple values, with definite lengths only.
 * Map keys are converted to strings. Byte strings are returned as lowercase hex.
 * @param data - The CBOR encoded bytes
 * @returns the decoded value
 * @throws {Error} If the data is malformed, uses unsupported features or has trailing bytes
 */
export const decodeCbor = (data: Buffer): CborValue => {
  let offset = 0;
  const take = (length: number) => {
    if (offset + length > data.length) {
      throw new Error('Truncated CBOR data');
    }
    const value = data.subarray(offset, offset + length);
    offset += length;
    return value;
  };
  const readArgument = (info: number) => {
    if (info < 24) return info;
    if (info === 24) return take(1).readUInt8(0);
    if (info === 25) return take(2).readUInt16BE(0);
    if (info === 26) return take(4).readUInt32BE(0);
    if (info === 27) {
      const value = take(8).readBigUInt64BE(0);
      if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error('CBOR integer too large');
      }
      return Number(value);
    }
    throw new Error('Unsupported CBOR length');
  };
  const read = (depth: number): CborValue => {
    if (depth > MAX_CBOR_DEPTH) {
      throw new Error('CBOR data nested too deeply');
    }
    const initial = take(1).readUInt8(0);
    // Major type in the 3 high bits, additional information in the 5 low bits
    const major = Math.floor(initial / 32);
    const info = initial % 32;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      if (info === 23) return undefined;
      throw new Error('Unsupported CBOR simple value');
    }
    const argument = readArgument(info);
    switch (major) {
      case 0:
        return argument;
      case 1:
        return -1 - argument;
      case 2:
        return take(argument).toString('hex');
      case 3:
        return take(argument).toString('utf-8');
      case 4:
        return Array.from({ length: argument }, () => read(depth + 1));
      case 5: {
        const map: Record<string, CborValue> = {};
        for (let i = 0; i < argument; i++) {
          const key = read(depth + 1);
          if (typeof key !== 'number' && typeof key !== 'string') {
            throw new Error('Unsupported CBOR map key');
          }
          map[String(key)] = read(depth + 1);
        }
        return map;
      }
      default:
        throw new Error('Unsupported CBOR tag');
    }
  };
  const value = read(0);
  if (offset !== data.length) {
    throw new Error('Trailing bytes after the CBOR data');
  }
  return value;
};

/**
 * The provisioning information extension. The field 1 is the number of certificates issued and the
 * field 3 the manufacturer; the other names are inferred from real chains:
 * - field 5, the evaluation of the running build by the RKP servers: `APPROVED`, with the verified
 *   boot hash and the fingerprint of the build, for the stock OSes; `NOT_APPROVED` for the custom ones;
 * - field 8, the verified boot state recorded when the key was provisioned (e.g. `orange`).
 */
export interface ProvisioningInfo {
  buildStatus?: string;
  certsIssued?: number;
  manufacturer?: string;
  provisionedVerifiedBootState?: string;
}

const asMap = (value: CborValue) =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value
    : undefined;

const asString = (value: CborValue) =>
  typeof value === 'string' ? value : undefined;

/**
 * Parses the value of the provisioning information extension.
 * @param value - The CBOR encoded extension value
 * @returns the {@link ProvisioningInfo}
 * @throws {Error} If the value is not a CBOR map
 */
export const parseProvisioningInfo = (value: Buffer): ProvisioningInfo => {
  const map = asMap(decodeCbor(value));
  if (!map) {
    throw new Error('The provisioning information is not a CBOR map');
  }
  return {
    buildStatus: asString(asMap(map['5'])?.['1']),
    certsIssued: typeof map['1'] === 'number' ? map['1'] : undefined,
    manufacturer: asString(map['3']),
    provisionedVerifiedBootState: asString(map['8']),
  };
};

const extractExtensionValue = (certificate: X509Certificate, oid: string) => {
  const asn1 = asn1js.fromBER(new Uint8Array(certificate.raw));
  const parsed = new pkijs.Certificate({ schema: asn1.result });
  const value = parsed.extensions
    ?.find((e) => e.extnID === oid)
    ?.extnValue.getValue();
  return value && Buffer.from(value);
};

/**
 * Reads the provisioning information extension of a chain, if any.
 * @param x509Chain - The chain, from the attested key to the root
 * @returns the {@link ProvisioningInfo} of the certificate issued by the RKP servers
 * @throws {Error} If the extension is malformed
 */
export const readProvisioningInfo = (
  x509Chain: readonly X509Certificate[]
): ProvisioningInfo | undefined => {
  for (const certificate of x509Chain) {
    const value = extractExtensionValue(certificate, PROVISIONING_INFO_OID);
    if (value) return parseProvisioningInfo(value);
  }
  return undefined;
};

const RKP_CA_SUBJECT = /(^|\n|, )O=Google LLC(\n|, )CN=Droid CA\d+$/;

/**
 * Whether the attestation key has been issued by the Google Remote Key Provisioning servers, rather
 * than injected in the factory: its chain goes through the 'Droid CA' intermediates or carries the
 * provisioning information extension.
 * @param x509Chain - The chain, from the attested key to the root
 * @param provisioningInfo - The provisioning information of the chain, if any
 * @returns true for a chain issued by the RKP servers
 */
export const isRkpChain = (
  x509Chain: readonly X509Certificate[],
  provisioningInfo: ProvisioningInfo | undefined
) =>
  provisioningInfo !== undefined ||
  x509Chain.some((certificate) => RKP_CA_SUBJECT.test(certificate.subject));

const BOOT_STATE_COLORS: Record<number, string> = {
  0: 'green',
  1: 'yellow',
  2: 'orange',
  3: 'red',
};

/** The checks of {@link checkRkpConsistency} which reject the attestation. */
export type RkpConsistencyCheck =
  | 'keymaster_record_in_rkp_chain'
  | 'provisioned_boot_state_mismatch';

/**
 * Checks the consistency between the attestation records and the provenance of a chain issued by the
 * Remote Key Provisioning servers. These inconsistencies are typical of an attestation forged in
 * software with a key issued by the RKP servers to another device, which would otherwise pass as a
 * stock OS (verified boot state `Verified` with a key that is not in the blocklists):
 * - a Keymaster record (attestation version below 100) in a chain issued by the RKP servers, which
 *   require KeyMint: the record wasn't produced by the TEE which holds the RKP key;
 * - a verified boot state different from the one recorded by the RKP servers when the key was
 *   provisioned, e.g. `orange` (unlocked bootloader) for an attestation of a locked device. Locking or
 *   unlocking the bootloader wipes the keys, so a genuine device can't attest another state.
 * @param params.attestationVersions - The attestation versions of the attested key and of the app attest key
 * @param params.provisioningInfo - The provisioning information of the chain, if any
 * @param params.rkp - Whether the chain has been issued by the RKP servers, see {@link isRkpChain}
 * @param params.verifiedBootState - The verified boot state attested by the attested key
 * @returns the failed check and its reason, undefined if the chain is consistent
 */
export const checkRkpConsistency = ({
  attestationVersions,
  provisioningInfo,
  rkp,
  verifiedBootState,
}: {
  attestationVersions: readonly number[];
  provisioningInfo: ProvisioningInfo | undefined;
  rkp: boolean;
  verifiedBootState: number;
}): undefined | { check: RkpConsistencyCheck; reason: string } => {
  if (!rkp) return undefined;
  const keymasterVersion = attestationVersions.find(
    (version) => version < FIRST_KEYMINT_ATTESTATION_VERSION
  );
  if (keymasterVersion !== undefined) {
    return {
      check: 'keymaster_record_in_rkp_chain',
      reason: `Keymaster attestation record (attestation version ${keymasterVersion}) in a chain issued by the Remote Key Provisioning servers, which require KeyMint.`,
    };
  }
  const attestedState = BOOT_STATE_COLORS[verifiedBootState];
  const provisionedState =
    provisioningInfo?.provisionedVerifiedBootState?.toLowerCase();
  if (
    provisionedState !== undefined &&
    attestedState !== undefined &&
    provisionedState !== attestedState
  ) {
    return {
      check: 'provisioned_boot_state_mismatch',
      reason: `Verified boot state ${attestedState}, but the Remote Key Provisioning servers recorded ${provisionedState} when the key was provisioned.`,
    };
  }
  return undefined;
};
