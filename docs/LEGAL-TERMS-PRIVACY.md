# Legal terms, privacy, and claims — decided L1B–L5A

Status: implemented 2026-12-27. Plain-language product copy, not legal advice. Where older copy conflicts on L1B–L5A, this file controls until counsel-filtered final terms replace it. L6–L12 remain open; L6 is not decided here.

## L1B — Sole proprietor

The operator is Arshad Khalil Redd, a sole proprietor, trading/site: dbprecept.us. No corporation or LLC stands between you and the operator. Plainly, a sole proprietor is personally liable for the business's obligations, subject to applicable law and enforceable limits in final counsel-reviewed terms; "as-is" language does not create a separate entity or eliminate liability the law does not allow to be eliminated. Governing law and venue are intentionally not chosen here: they remain open and counsel-filtered, and no jurisdiction, court, arbitration, or waiver is agreed by this document alone.

## L2B — Every operator power, disclosed

- Code search in this pass found no `onlyOwner`/`Ownable`/pause/upgrade power in this repo's own contracts (vendored `lib/` excluded); that is not proof about deployed bytecode, factories, or other contracts, whose privileges are unknown until verified and must not be marketed as "no admin" before then.
- A deployer/factory operator can choose deployment parameters, publish new generations/migrations, and stop supporting old generations off-chain; migration guidance does not move user funds without user authorization as the contracts require.
- Whoever holds a wallet's keys/factors controls that wallet; guardians/recovery factors, if appointed, can participate in recovery as the rules allow, and a compromised/colluding set is a disclosed risk.
- RPC, bundler, paymaster, relayer, hosting, and app-distribution operators can delay, censor, rate-limit, or refuse service.
- The operator can change website/app/off-chain services prospectively, suspend off-chain access for abuse/security/legal compliance, and respond to legal process. If a power is later found and not listed, add it here before relying on it.

## L3A — Exact claim

Exact claim: **designed PQ-safe/recoverable, unaudited**. Limits plainly: "designed" is intent, not proof or a guarantee of post-quantum safety or recovery; unaudited means not audited and not security-validated; WOTS key reuse, lost factors, bugs, or chain/RPC failure can cause loss; no "quantum-proof", "guaranteed recovery", or "always recoverable" claim is made.

## L4A — Biometric / State ID

Checks, where offered, are on-device only with explicit consent before use. Raw biometric/State-ID data must not be retained by the operator and must not be put on-chain; only the minimum result/commitment/attestation disclosed at consent may leave the device. This repo's rulings note on-device ID/face interfaces are not present here; any implementation must meet this rule or not be offered.

## L5A — Data rights

Collect the minimum data needed for the requested feature. Operator-held metadata must be encrypted in transit and at rest where the operator controls storage, access-limited to operating/securing/legal compliance. Users have export and delete rights for operator-held personal data/metadata, subject to legal holds and legally required/permitted security records; public on-chain data cannot be deleted by the operator. Retention beyond the stated purpose is not authorized.

## Still open

L6, L7, L8, L9, L10, L11, and L12 remain open, including governing law/venue (counsel-filtered), audit, insurance, entity/tax, DMCA, accessibility, launch/real funds. Nothing here authorizes contacting/commissioning, spending, deploying, gas, signing, or Tim release.
