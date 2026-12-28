// SA6B on-device biometric client: WebAuthn/passkey with platform
// authenticator (Touch ID / Face ID / Windows Hello / Android biometric)
// where available. Fail closed: no platform UV authenticator, no ceremony.
// No vendor SDK, no raw biometric access or retention: the browser/OS keeps
// biometrics on-device; only the signed WebAuthn response leaves this code.
"use strict";

function b64urlToBytes(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  const bin = atob(padded);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function bytesToB64url(buffer) {
  let bin = "";
  for (const byte of new Uint8Array(buffer)) bin += String.fromCharCode(byte);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function requirePlatformUv() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("WebAuthn unavailable: fail closed");
  }
  const available = await PublicKeyCredential
    .isUserVerifyingPlatformAuthenticatorAvailable();
  if (!available) {
    throw new Error("No user-verifying platform authenticator: fail closed");
  }
}
// Enroll a platform passkey. challenge: base64url from the verifier's
// issue_challenge(purpose="enroll"); userId: opaque bytes (never biometric).
export async function enrollPlatformPasskey({ challenge, rpId, rpName,
    userId, userName, timeoutMs = 120000 }) {
  await requirePlatformUv();
  const credential = await navigator.credentials.create({ publicKey: {
    challenge: b64urlToBytes(challenge),
    rp: { id: rpId, name: rpName },
    user: { id: b64urlToBytes(userId), name: userName, displayName: userName },
    pubKeyCredParams: [{ type: "public-key", alg: -7 },
                       { type: "public-key", alg: -8 }],
    authenticatorSelection: { authenticatorAttachment: "platform",
      residentKey: "preferred", requireResidentKey: false,
      userVerification: "required" },
    attestation: "none", timeout: timeoutMs,
  }});
  if (!credential) throw new Error("Enrollment cancelled: fail closed");
  return { id: credential.id, type: credential.type,
    clientDataJSON: bytesToB64url(credential.response.clientDataJSON),
    attestationObject: bytesToB64url(credential.response.attestationObject) };
}
// Assert with the platform authenticator. challenge must be the live,
// vault/session/epoch/expiry-bound challenge issued by the verifier.
export async function assertPlatformPasskey({ challenge, rpId, credentialId,
    timeoutMs = 120000 }) {
  await requirePlatformUv();
  const allowCredentials = credentialId ? [{ type: "public-key",
    id: b64urlToBytes(credentialId), transports: ["internal"] }] : [];
  const assertion = await navigator.credentials.get({ publicKey: {
    challenge: b64urlToBytes(challenge), rpId, allowCredentials,
    userVerification: "required", timeout: timeoutMs,
  }});
  if (!assertion) throw new Error("Assertion cancelled: fail closed");
  const r = assertion.response;
  return { id: assertion.id, type: assertion.type,
    clientDataJSON: bytesToB64url(r.clientDataJSON),
    authenticatorData: bytesToB64url(r.authenticatorData),
    signature: bytesToB64url(r.signature) };
}
