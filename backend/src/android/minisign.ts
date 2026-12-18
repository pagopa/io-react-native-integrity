import * as crypto from 'crypto';

/**
 * Minimal implementation of the minisign signature verification, equivalent to:
 * `minisign -V -p <public key file> -m <file>`
 * Both the prehashed signatures (`ED`, the default since minisign 0.11, BLAKE2b-512 of the file) and
 * the legacy ones (`Ed`, the file itself) are supported.
 * {@link https://jedisct1.github.io/minisign/#signature-format}
 */

const KEY_ALGORITHM = 'Ed';
const PREHASHED_ALGORITHM = 'ED';
const KEY_ID_LENGTH = 8;
const ED25519_PUBLIC_KEY_LENGTH = 32;
const ED25519_SIGNATURE_LENGTH = 64;
const TRUSTED_COMMENT_PREFIX = 'trusted comment: ';

// DER prefix of an Ed25519 SubjectPublicKeyInfo, followed by the 32 bytes of the raw key
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** A minisign public key. */
export type MinisignPublicKey = {
  /** The key id, as printed by minisign (hex, uppercase). */
  keyId: string;
  key: crypto.KeyObject;
};

const decodeBase64 = (value: string, what: string) => {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw new Error(`Invalid minisign ${what}`);
  }
  return Buffer.from(value, 'base64');
};

// minisign prints the key id as a little endian 64 bit integer
const formatKeyId = (keyId: Buffer) =>
  Buffer.from(keyId).reverse().toString('hex').toUpperCase();

/**
 * Parses a minisign public key, either the base64 line or the whole `minisign.pub` file, whose
 * first line is an untrusted comment.
 * @param value - The public key.
 * @returns the {@link MinisignPublicKey}.
 * @throws {Error} - If the key is malformed.
 */
export const parseMinisignPublicKey = (value: string): MinisignPublicKey => {
  const lines = value.trim().split(/\r?\n/);
  const encoded = lines[lines.length - 1]?.trim() ?? '';
  const raw = decodeBase64(encoded, 'public key');
  if (
    raw.length !== 2 + KEY_ID_LENGTH + ED25519_PUBLIC_KEY_LENGTH ||
    raw.subarray(0, 2).toString('latin1') !== KEY_ALGORITHM
  ) {
    throw new Error('Invalid minisign public key');
  }
  return {
    keyId: formatKeyId(raw.subarray(2, 2 + KEY_ID_LENGTH)),
    key: crypto.createPublicKey({
      key: Buffer.concat([
        ED25519_SPKI_PREFIX,
        raw.subarray(2 + KEY_ID_LENGTH),
      ]),
      format: 'der',
      type: 'spki',
    }),
  };
};

/**
 * Verifies a minisign signature: the signature of the message, made by the given public key, and the
 * global signature of the trusted comment.
 * @param options.message - The signed message.
 * @param options.signature - The content of the `.minisig` file.
 * @param options.publicKey - The public key, see {@link parseMinisignPublicKey}.
 * @returns the trusted comment, without the `trusted comment: ` prefix.
 * @throws {Error} - If the signature is malformed, made by another key or invalid.
 */
export const verifyMinisignSignature = (options: {
  message: Buffer;
  signature: string;
  publicKey: string | MinisignPublicKey;
}): string => {
  const publicKey =
    typeof options.publicKey === 'string'
      ? parseMinisignPublicKey(options.publicKey)
      : options.publicKey;
  const lines = options.signature.split(/\r?\n/);
  const [
    untrustedComment,
    encodedSignature,
    trustedComment,
    encodedGlobalSignature,
  ] = lines;
  if (
    !untrustedComment?.startsWith('untrusted comment:') ||
    encodedSignature === undefined ||
    !trustedComment?.startsWith(TRUSTED_COMMENT_PREFIX) ||
    encodedGlobalSignature === undefined ||
    lines.slice(4).some((line) => line.trim() !== '')
  ) {
    throw new Error('Invalid minisign signature file');
  }
  const signature = decodeBase64(encodedSignature.trim(), 'signature');
  if (signature.length !== 2 + KEY_ID_LENGTH + ED25519_SIGNATURE_LENGTH) {
    throw new Error('Invalid minisign signature file');
  }
  const algorithm = signature.subarray(0, 2).toString('latin1');
  if (algorithm !== PREHASHED_ALGORITHM && algorithm !== KEY_ALGORITHM) {
    throw new Error(`Unsupported minisign signature algorithm: ${algorithm}`);
  }
  const keyId = formatKeyId(signature.subarray(2, 2 + KEY_ID_LENGTH));
  if (keyId !== publicKey.keyId) {
    throw new Error(`Minisign signature made by another key: ${keyId}`);
  }
  const signatureBytes = signature.subarray(2 + KEY_ID_LENGTH);
  const signed =
    algorithm === PREHASHED_ALGORITHM
      ? crypto.createHash('blake2b512').update(options.message).digest()
      : options.message;
  if (!crypto.verify(null, signed, publicKey.key, signatureBytes)) {
    throw new Error('Invalid minisign signature');
  }
  const comment = trustedComment.slice(TRUSTED_COMMENT_PREFIX.length);
  const globalSignature = decodeBase64(
    encodedGlobalSignature.trim(),
    'global signature'
  );
  if (
    globalSignature.length !== ED25519_SIGNATURE_LENGTH ||
    !crypto.verify(
      null,
      Buffer.concat([signatureBytes, Buffer.from(comment, 'utf-8')]),
      publicKey.key,
      globalSignature
    )
  ) {
    throw new Error('Invalid minisign trusted comment signature');
  }
  return comment;
};
