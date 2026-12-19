export declare const Profile: Readonly<{
  CryptoWeb: 0;
  BankingCritical: 1;
  SingularityEmergency: 2;
}>;

export declare const AlgoId: Readonly<{
  X25519: 0;
  MlKem768: 1;
  MlKem1024: 2;
  Ed25519: 3;
  MlDsa65: 4;
  MlDsa87: 5;
  SlhDsaShake256f: 6;
  Aes256Gcm: 7;
  ChaCha20Poly1305: 8;
}>;

export declare const AlgoStatus: Readonly<{
  Active: 0;
  Deprecated: 1;
  Compromised: 2;
  Revoked: 3;
}>;

export declare class AegisPqc {
  constructor(libPath?: string);
  readonly epoch: number;
  readonly mode: number;
  selectSigSuite(profile: number): number;
  selectKemSuite(profile: number): number;
  applyAlgoUpdate(epoch: number, algo: number, status: number): void;
  sigKeygen(profile: number, suite: number): unknown;
  sigSign(profile: number, keypair: unknown, msgBuffer: Uint8Array): Buffer;
  close(): void;
}
