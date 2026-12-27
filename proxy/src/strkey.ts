import crypto from 'node:crypto';
import { i128ToBeBytes } from './stroops.ts';

/**
 * Pure-Node Stellar StrKey (SEP-0023) & Protocol 30 Soroban XDR Transaction Builder.
 * Zero external dependencies — powered exclusively by `node:crypto` Ed25519 & `Buffer`.
 */

export const TESTNET_NETWORK_PASSPHRASE = 'Test SDF Network ; September 2015';
export const PUBNET_NETWORK_PASSPHRASE = 'Public Global Stellar Network ; September 2015';

const VERSION_ACCOUNT_ID = 6 << 3; // 'G' (0x30)
const VERSION_SECRET_SEED = 18 << 3; // 'S' (0x90)
const VERSION_CONTRACT = 2 << 3; // 'C' (0x10)

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_LOOKUP = new Map<string, number>(
  BASE32_ALPHABET.split('').map((ch, idx) => [ch, idx]),
);

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/**
 * CRC16-XModem checksum (polynomial 0x1021, initial value 0x0000).
 */
export function crc16Xmodem(data: Uint8Array): number {
  let crc = 0x0000;
  for (let i = 0; i < data.length; i++) {
    crc ^= (data[i] ?? 0) << 8;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31] ?? '';
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31] ?? '';
  }
  return out;
}

function base32Decode(str: string): Buffer | null {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < str.length; i++) {
    const ch = str[i] ?? '';
    const idx = BASE32_LOOKUP.get(ch);
    if (idx === undefined) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function encodeStrKey(versionByte: number, payload32: Uint8Array): string {
  if (payload32.length !== 32) {
    throw new RangeError(`StrKey payload must be 32 bytes, got ${payload32.length}`);
  }
  const body = Buffer.alloc(33);
  body[0] = versionByte;
  Buffer.from(payload32).copy(body, 1);
  const crc = crc16Xmodem(body);
  const full = Buffer.alloc(35);
  body.copy(full, 0);
  full.writeUInt16LE(crc, 33);
  return base32Encode(full);
}

function decodeStrKey(encoded: string, expectedVersion: number): Buffer | null {
  if (encoded.length !== 56) return null;
  const decoded = base32Decode(encoded);
  if (!decoded || decoded.length !== 35) return null;
  if (decoded[0] !== expectedVersion) return null;
  const body = decoded.subarray(0, 33);
  const expectedCrc = crc16Xmodem(body);
  const actualCrc = decoded.readUInt16LE(33);
  if (expectedCrc !== actualCrc) return null;
  return Buffer.from(decoded.subarray(1, 33));
}

export function encodeEd25519PublicKey(raw32: Uint8Array): string {
  return encodeStrKey(VERSION_ACCOUNT_ID, raw32);
}

export function decodeEd25519PublicKey(address: string): Buffer {
  const raw = decodeStrKey(address, VERSION_ACCOUNT_ID);
  if (!raw) throw new Error(`Invalid Stellar Ed25519 public key: "${address}"`);
  return raw;
}

export function encodeEd25519SecretSeed(raw32: Uint8Array): string {
  return encodeStrKey(VERSION_SECRET_SEED, raw32);
}

export function decodeEd25519SecretSeed(seed: string): Buffer {
  const raw = decodeStrKey(seed, VERSION_SECRET_SEED);
  if (!raw) throw new Error('Invalid Stellar Ed25519 secret seed');
  return raw;
}

export function encodeContractId(raw32: Uint8Array): string {
  return encodeStrKey(VERSION_CONTRACT, raw32);
}

export function decodeContractId(contractId: string): Buffer {
  const raw = decodeStrKey(contractId, VERSION_CONTRACT);
  if (!raw) throw new Error(`Invalid Soroban Contract ID: "${contractId}"`);
  return raw;
}

export function isValidStellarPublicKey(address: string): boolean {
  return decodeStrKey(address, VERSION_ACCOUNT_ID) !== null;
}

export function isValidStellarSecretSeed(seed: string): boolean {
  return decodeStrKey(seed, VERSION_SECRET_SEED) !== null;
}

export function isValidContractId(contractId: string): boolean {
  return decodeStrKey(contractId, VERSION_CONTRACT) !== null;
}

/**
 * Ephemeral in-memory Stellar Ed25519 signer whose `toJSON()` and `inspect()` NEVER expose raw secret seeds.
 */
export interface EphemeralStellarKeypair {
  readonly publicKey: string;
  readonly rawPublicKey: Buffer;
  readonly signatureHint: Buffer;
  sign(payload: Uint8Array): Buffer;
  verify(payload: Uint8Array, signature: Uint8Array): boolean;
  toJSON(): { publicKey: string; secretSeed: '[REDACTED:IN_MEMORY_ONLY]' };
}

export function generateEphemeralStellarKeypair(): EphemeralStellarKeypair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPublicKey = Buffer.from(spkiDer.subarray(-32));
  const publicKeyStr = encodeEd25519PublicKey(rawPublicKey);
  const signatureHint = Buffer.from(rawPublicKey.subarray(28, 32));

  return {
    publicKey: publicKeyStr,
    rawPublicKey,
    signatureHint,
    sign(payload: Uint8Array): Buffer {
      return Buffer.from(crypto.sign(null, payload, privateKey));
    },
    verify(payload: Uint8Array, signature: Uint8Array): boolean {
      return crypto.verify(null, payload, publicKey, signature);
    },
    toJSON() {
      return { publicKey: publicKeyStr, secretSeed: '[REDACTED:IN_MEMORY_ONLY]' };
    },
  };
}

export function keypairFromRawSeed(seed32: Uint8Array): EphemeralStellarKeypair {
  if (seed32.length !== 32) {
    throw new RangeError('Ed25519 seed must be 32 bytes');
  }
  const pkcs8Der = Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(seed32)]);
  const privateKey = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
  const publicKey = crypto.createPublicKey(privateKey);
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPublicKey = Buffer.from(spkiDer.subarray(-32));
  const publicKeyStr = encodeEd25519PublicKey(rawPublicKey);
  const signatureHint = Buffer.from(rawPublicKey.subarray(28, 32));

  return {
    publicKey: publicKeyStr,
    rawPublicKey,
    signatureHint,
    sign(payload: Uint8Array): Buffer {
      return Buffer.from(crypto.sign(null, payload, privateKey));
    },
    verify(payload: Uint8Array, signature: Uint8Array): boolean {
      return crypto.verify(null, payload, publicKey, signature);
    },
    toJSON() {
      return { publicKey: publicKeyStr, secretSeed: '[REDACTED:IN_MEMORY_ONLY]' };
    },
  };
}

// ============================================================================
// Pure-Node XDR Encoding Primitives (Stellar / Soroban Protocol 30)
// ============================================================================

export function xdrU32(val: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(val >>> 0, 0);
  return b;
}

export function xdrI64(val: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigInt64BE(val, 0);
  return b;
}

export function xdrU64(val: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(val, 0);
  return b;
}

export function xdrOpaque(data: Uint8Array): Buffer {
  const buf = Buffer.from(data);
  const padLen = (4 - (buf.length % 4)) % 4;
  return Buffer.concat([xdrU32(buf.length), buf, Buffer.alloc(padLen)]);
}

export function xdrString(text: string): Buffer {
  return xdrOpaque(Buffer.from(text, 'utf8'));
}

export function xdrMuxedAccountEd25519(publicKeyG: string): Buffer {
  // KEY_TYPE_ED25519 = 0
  return Buffer.concat([xdrU32(0), decodeEd25519PublicKey(publicKeyG)]);
}

export function xdrPublicKeyEd25519(publicKeyG: string): Buffer {
  // PUBLIC_KEY_TYPE_ED25519 = 0
  return Buffer.concat([xdrU32(0), decodeEd25519PublicKey(publicKeyG)]);
}

export function xdrScAddress(address: string): Buffer {
  if (isValidStellarPublicKey(address)) {
    // SC_ADDRESS_TYPE_ACCOUNT = 0, PUBLIC_KEY_TYPE_ED25519 = 0
    return Buffer.concat([xdrU32(0), xdrU32(0), decodeEd25519PublicKey(address)]);
  }
  if (isValidContractId(address)) {
    // SC_ADDRESS_TYPE_CONTRACT = 1
    return Buffer.concat([xdrU32(1), decodeContractId(address)]);
  }
  throw new Error(`Unsupported Stellar SCAddress: "${address}"`);
}

// SCVal encoders (matching stellar-xdr v30.0.0 ScValType discriminants)
export const ScVal = {
  bool(v: boolean): Buffer {
    return Buffer.concat([xdrU32(0), xdrU32(v ? 1 : 0)]);
  },
  u32(v: number): Buffer {
    return Buffer.concat([xdrU32(3), xdrU32(v)]);
  },
  u64(v: bigint): Buffer {
    return Buffer.concat([xdrU32(5), xdrU64(v)]);
  },
  i128(v: bigint): Buffer {
    // ScValType::I128 = 10; Int128Parts { hi: i64, lo: u64 } == 16-byte BE two's complement
    return Buffer.concat([xdrU32(10), i128ToBeBytes(v)]);
  },
  bytes(buf: Uint8Array): Buffer {
    return Buffer.concat([xdrU32(13), xdrOpaque(buf)]);
  },
  symbol(sym: string): Buffer {
    return Buffer.concat([xdrU32(15), xdrString(sym)]);
  },
  vec(items: readonly Buffer[]): Buffer {
    // ScValType::Vec = 16; Option<ScVec> -> Some (1) + length + items
    return Buffer.concat([xdrU32(16), xdrU32(1), xdrU32(items.length), ...items]);
  },
  address(addr: string): Buffer {
    return Buffer.concat([xdrU32(18), xdrScAddress(addr)]);
  },
};

export function networkIdHash(networkPassphrase: string): Buffer {
  return crypto.createHash('sha256').update(networkPassphrase, 'utf8').digest();
}

/**
 * Derives the exact deterministic Soroban Contract ID (`C...`) for `CreateContract` from address + 32-byte salt.
 */
export function deriveContractIdFromAddress(
  networkPassphrase: string,
  deployerG: string,
  salt32: Uint8Array,
): string {
  if (salt32.length !== 32) throw new RangeError('salt32 must be 32 bytes');
  // EnvelopeType::ContractId = 8
  // HashIdPreimage::ContractId { network_id, contract_id_preimage }
  // ContractIdPreimage::Address = 0 { address: ScAddress, salt: Uint256 }
  const preimage = Buffer.concat([
    xdrU32(8),
    networkIdHash(networkPassphrase),
    xdrU32(0),
    xdrScAddress(deployerG),
    Buffer.from(salt32),
  ]);
  const hash = crypto.createHash('sha256').update(preimage).digest();
  return encodeContractId(hash);
}

export function buildPaymentOpXdr(destinationG: string, amountStroops: bigint): Buffer {
  return Buffer.concat([
    xdrU32(0), // Operation.sourceAccount = None
    xdrU32(1), // OperationType::Payment = 1
    xdrMuxedAccountEd25519(destinationG),
    xdrU32(0), // AssetType::Native = 0 (XLM)
    xdrI64(amountStroops),
  ]);
}

export function buildManageDataOpXdr(name: string, value: Uint8Array): Buffer {
  return Buffer.concat([
    xdrU32(0), // Operation.sourceAccount = None
    xdrU32(10), // OperationType::ManageData = 10
    xdrString(name),
    xdrU32(1), // Some(DataValue)
    xdrOpaque(value),
  ]);
}

export function buildUploadWasmOpXdr(wasmBytes: Uint8Array): Buffer {
  return Buffer.concat([
    xdrU32(0), // Operation.sourceAccount = None
    xdrU32(24), // OperationType::InvokeHostFunction = 24
    xdrU32(2), // HostFunctionType::UploadContractWasm = 2
    xdrOpaque(wasmBytes),
    xdrU32(0), // auth: empty VecM<SorobanAuthorizationEntry>
  ]);
}

export function buildCreateContractOpXdr(
  deployerG: string,
  salt32: Uint8Array,
  wasmHash32: Uint8Array,
  authEntriesXdr: readonly Buffer[] = [],
): Buffer {
  return Buffer.concat([
    xdrU32(0), // Operation.sourceAccount = None
    xdrU32(24), // OperationType::InvokeHostFunction = 24
    xdrU32(1), // HostFunctionType::CreateContract = 1
    // ContractIdPreimage::Address = 0
    xdrU32(0),
    xdrScAddress(deployerG),
    Buffer.from(salt32),
    // ContractExecutable::Wasm = 0
    xdrU32(0),
    Buffer.from(wasmHash32),
    // auth entries
    xdrU32(authEntriesXdr.length),
    ...authEntriesXdr,
  ]);
}

export function buildInvokeContractOpXdr(
  contractId: string,
  functionName: string,
  args: readonly Buffer[],
  authEntriesXdr: readonly Buffer[] = [],
): Buffer {
  return Buffer.concat([
    xdrU32(0), // Operation.sourceAccount = None
    xdrU32(24), // OperationType::InvokeHostFunction = 24
    xdrU32(0), // HostFunctionType::InvokeContract = 0
    xdrScAddress(contractId),
    xdrString(functionName),
    xdrU32(args.length),
    ...args,
    xdrU32(authEntriesXdr.length),
    ...authEntriesXdr,
  ]);
}

export interface BuildTxParams {
  sourceG: string;
  feeStroops: number;
  sequence: bigint;
  operations: readonly Buffer[];
  memoHash32?: Uint8Array;
  memoText?: string;
  sorobanTransactionDataXdr?: Uint8Array;
}

export function buildTransactionBodyXdr(params: BuildTxParams): Buffer {
  let memoBuf: Buffer;
  if (params.memoHash32) {
    if (params.memoHash32.length !== 32) throw new RangeError('memoHash32 must be 32 bytes');
    memoBuf = Buffer.concat([xdrU32(3), Buffer.from(params.memoHash32)]);
  } else if (params.memoText) {
    memoBuf = Buffer.concat([xdrU32(1), xdrString(params.memoText.slice(0, 28))]);
  } else {
    memoBuf = xdrU32(0); // MEMO_NONE
  }

  const extBuf = params.sorobanTransactionDataXdr
    ? Buffer.concat([xdrU32(1), Buffer.from(params.sorobanTransactionDataXdr)])
    : xdrU32(0);

  return Buffer.concat([
    xdrMuxedAccountEd25519(params.sourceG),
    xdrU32(params.feeStroops),
    xdrI64(params.sequence),
    xdrU32(0), // Preconditions::PRECOND_NONE
    memoBuf,
    xdrU32(params.operations.length),
    ...params.operations,
    extBuf,
  ]);
}

/**
 * Computes transaction hash and signs a Stellar TransactionEnvelope (v1, ENVELOPE_TYPE_TX = 2).
 */
export function signTransactionEnvelope(
  txBodyXdr: Buffer,
  networkPassphrase: string,
  signers: readonly EphemeralStellarKeypair[],
): { txHashHex: string; envelopeXdrBase64: string } {
  const signingPayload = Buffer.concat([
    networkIdHash(networkPassphrase),
    xdrU32(2), // EnvelopeType::Tx = 2
    txBodyXdr,
  ]);
  const txHash = crypto.createHash('sha256').update(signingPayload).digest();

  const decoratedSigs = signers.map((signer) => {
    const sig = signer.sign(txHash);
    return Buffer.concat([signer.signatureHint, xdrOpaque(sig)]);
  });

  const envelope = Buffer.concat([
    xdrU32(2), // EnvelopeType::Tx = 2
    txBodyXdr,
    xdrU32(decoratedSigs.length),
    ...decoratedSigs,
  ]);

  return {
    txHashHex: txHash.toString('hex'),
    envelopeXdrBase64: envelope.toString('base64'),
  };
}
