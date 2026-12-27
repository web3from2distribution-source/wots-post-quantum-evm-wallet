# 49A ESTP9 engine, plain source public

Status: NOT_DEPLOYED. Designed PQ-safe/recoverable, unaudited.

Plain source public: source in this repository is plain and public for scrutiny. License rights are as stated in LICENSE; no additional license grant is invented here.

ESTP9 engine itself: WOTSVerifier.sol (signature verification), DBPreceptPQWallet.sol (validation/rotation/execution), DBPreceptPermitRegistry.sol (bounded permit issuance/use). These are the engine.

Very limited logic elsewhere: StorkWalletFactory/deployers only create/predict and enroll-gate; modules only identity/queue/storage/content policy state; app/BAV only present, route, encrypt client-side and call engine ABIs. No duplicate signing, permit, or recovery-secret logic elsewhere; scan fails proof if found.

Open: ESTP9 expansion/definition, license grant beyond public scrutiny, on-device biometric/State-ID check (64A, no vendor, partial), enrollment minimum, replacement delay, roster/authenticity.
