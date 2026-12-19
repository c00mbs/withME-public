// Biometric unlock as an ADDITIONAL factor only (SPEC §13.5).
// Rules, enforced here and in vault.ts:
//  1. A biometric factor can be enrolled only by an already-unlocked identity.
//  2. Biometric alone can NEVER unlock a vault. `unlockWithBiometric()` always
//     throws AuthError — by design, and proven by test.
//  3. Biometric + passphrase CAN unlock: the passphrase still derives the KEK;
//     the biometric verification is a second gate that must also pass.
//  4. NO biometric template, embedding, or sample is ever stored. The factors
//     table holds only a provider id and an opaque factor reference.
//  5. A factor can be revoked; revocation is a timestamp, auditable.
import { randomUUID } from "node:crypto";
import { sha256Hex } from "./crypto";
import type { BiometricProvider } from "./types";

/** Testable stub provider. In production the host platform supplies a real
 *  provider (OS keychain / WebAuthn / device biometrics); the package only
 *  consumes the boolean it returns. */
export class StubBiometricProvider implements BiometricProvider {
  readonly providerId: string;
  private allow: boolean;
  private calls = 0;

  constructor(providerId = "stub-biometric", allow = true) {
    this.providerId = providerId;
    this.allow = allow;
  }

  setAllow(allow: boolean): void {
    this.allow = allow;
  }

  verifyCount(): number {
    return this.calls;
  }

  verify(): boolean {
    this.calls++;
    return this.allow;
  }
}

/** Opaque, non-reversible reference for a factor. Derived from provider id +
 *  a random salt — it identifies the factor, it cannot reconstruct a sample. */
export function factorRef(providerId: string): string {
  return sha256Hex(`biometric-factor:${providerId}:${randomUUID()}`).slice(0, 32);
}
