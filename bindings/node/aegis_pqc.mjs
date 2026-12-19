/**
 * AEGIS-PQC Node.js / JavaScript / TypeScript Binding (via `koffi` over aegis_pqc C-ABI).
 * Install koffi: `npm install koffi`
 */

import koffi from "koffi";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const Profile = Object.freeze({
  CryptoWeb: 0,
  BankingCritical: 1,
  SingularityEmergency: 2,
});

export const AlgoId = Object.freeze({
  X25519: 0,
  MlKem768: 1,
  MlKem1024: 2,
  Ed25519: 3,
  MlDsa65: 4,
  MlDsa87: 5,
  SlhDsaShake256f: 6,
  Aes256Gcm: 7,
  ChaCha20Poly1305: 8,
});

export const AlgoStatus = Object.freeze({
  Active: 0,
  Deprecated: 1,
  Compromised: 2,
  Revoked: 3,
});

const AegisBytes = koffi.struct("AegisBytes", {
  ptr: "void *",
  len: "size_t",
  cap: "size_t",
});

function defaultLibPath() {
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const release = path.resolve(dir, "../../target/release");
  if (process.platform === "win32") return path.join(release, "aegis_pqc.dll");
  if (process.platform === "darwin") return path.join(release, "libaegis_pqc.dylib");
  return path.join(release, "libaegis_pqc.so");
}

export class AegisPqc {
  constructor(libPath = defaultLibPath()) {
    this.lib = koffi.load(libPath);
    this._policyCreate = this.lib.func("void *aegis_policy_create()");
    this._policyDestroy = this.lib.func("void aegis_policy_destroy(void *)");
    this._policyEpoch = this.lib.func("uint64_t aegis_policy_epoch(void *)");
    this._policyMode = this.lib.func("uint8_t aegis_policy_mode(void *)");
    this._selectSig = this.lib.func("uint8_t aegis_pqc_select_sig_suite(void *, uint8_t)");
    this._selectKem = this.lib.func("uint8_t aegis_pqc_select_kem_suite(void *, uint8_t)");
    this._applyUpdate = this.lib.func("int32_t aegis_policy_apply_algo_update(void *, uint64_t, uint8_t, uint8_t)");
    this._bytesFree = this.lib.func("void aegis_bytes_free(AegisBytes)");
    this._sigKeygen = this.lib.func("int32_t aegis_sig_keygen(void *, uint8_t, uint8_t, _Out_ void **)");
    this._sigDestroy = this.lib.func("void aegis_sig_keypair_destroy(void *)");
    this._sigSign = this.lib.func("int32_t aegis_sig_sign(void *, uint8_t, void *, const uint8_t *, size_t, _Out_ AegisBytes *)");

    this.policy = this._policyCreate();
  }

  get epoch() { return Number(this._policyEpoch(this.policy)); }
  get mode() { return this._policyMode(this.policy); }
  selectSigSuite(profile) { return this._selectSig(this.policy, profile); }
  selectKemSuite(profile) { return this._selectKem(this.policy, profile); }

  applyAlgoUpdate(epoch, algo, status) {
    const rc = this._applyUpdate(this.policy, epoch, algo, status);
    if (rc !== 0) throw new Error(`AEGIS-PQC update rejected (${rc})`);
  }

  sigKeygen(profile, suite) {
    const out = [null];
    const rc = this._sigKeygen(this.policy, profile, suite, out);
    if (rc !== 0) throw new Error(`AEGIS-PQC sig_keygen failed (${rc})`);
    return out[0];
  }

  sigSign(profile, keypair, msgBuffer) {
    const out = {};
    const rc = this._sigSign(this.policy, profile, keypair, msgBuffer, msgBuffer.length, out);
    if (rc !== 0) throw new Error(`AEGIS-PQC sig_sign failed (${rc})`);
    const copy = Buffer.from(koffi.decode(out.ptr, "uint8_t", out.len));
    this._bytesFree(out);
    return copy;
  }

  close() {
    if (this.policy) {
      this._policyDestroy(this.policy);
      this.policy = null;
    }
  }
}
