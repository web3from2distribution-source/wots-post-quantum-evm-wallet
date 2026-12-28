# Legal terms, privacy, and claims — decided L1B–L5A, L7A–L12A (L6 held)

Status: implemented 2026-12-27. Plain-language product copy, not legal advice. Where older copy conflicts on L1B–L5A or L7A–L12A, this file controls until counsel-filtered final terms replace it. L7A–L12A are decided below. L6 (DMCA) is held pending the Tim repository/direct ruling; it is not implemented or decided here.

## L1B — Sole proprietor

The operator is Arshad Khalil Redd, a sole proprietor, trading/site: dbprecept.us. No corporation or LLC stands between you and the operator. Plainly, a sole proprietor is personally liable for the business's obligations, subject to applicable law and enforceable limits in final counsel-reviewed terms; "as-is" language does not create a separate entity or eliminate liability the law does not allow to be eliminated. California is the governing-law state (R4). Counsel will set venue and arbitration later; venue and arbitration are not chosen yet.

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

## L7A — Uploader liable; encrypted storage; no scanning; legal process only

The uploader is solely liable for content they upload, including its legality, accuracy, and whether they own or have every right needed to upload, store, and share it. The uploader is responsible for claims arising from their uploads. Uploading grants no ownership to the operator, only permission to store, transmit, and display the encrypted content as the uploader instructs.

Encrypted uploads are stored as provided. The operator does not scan, decrypt, read, or moderate the plaintext of encrypted uploads in ordinary operation, and does not promise that it can do so. For encrypted uploads, this section controls over any general moderation language elsewhere in this file. Metadata and security signals may be used to operate and secure the service, not to read uploaded content.

The operator will not voluntarily disclose, decrypt, remove, or restrict an encrypted upload except on the uploader's instruction or under valid legal process only — a court order, warrant, subpoena, or other binding lawful demand — and then only as that process requires. Where lawful and practicable, the operator will notify the uploader. This section creates no DMCA notice, counter-notice, agent, or takedown process; L6 is held pending the Tim repository/direct ruling and is not implemented here.

## L8A — Storage price, rounding, minimum, no refunds, tax included, prospective renewal

Where paid storage is offered, the price is $0.45/GB/year. Stored usage is rounded up to the nearest MB, and each purchase has a $0.01 minimum charge. There are no refunds for unused time, unused space, deletion, or cancellation, except where non-waivable law requires one. Taxes are included in the stated price; tax is not added on top of it. Renewal changes are prospective only: a changed price applies only to a renewal term that begins after notice of the change, never retroactively to a term already paid for. A user who does not accept a renewal price may decline renewal and export or delete stored content before that renewal term begins. This section creates no charge where no paid storage is bought.

## L9A — Exact claims and plain limits

The exact claim only is: **designed PQ-safe/recoverable, unaudited**. Its plain limits must appear with it wherever it is used: "designed" is intent, not proof; the system is unaudited; recovery can fail; and no claim is made that it is quantum-proof, guaranteed recoverable, safe, secure, audited, insured, legally compliant, or fit for real funds. Storage and price claims are limited to L8A. Source scrutiny under L11A is not an audit. No broader claim is authorized by this file, and any copy that states more must be corrected to this exact claim and these limits.

## L10A — Software only; no custody, yield, or token sale; counsel opinion later

This is software only. The operator provides software and related off-chain tools; it does not take custody of user keys, funds, assets, or content keys, and is not a bank, broker, exchange, custodian, or fiduciary. There is no yield, interest, earnings, or return promised or provided by the operator, and no token sale, token offering, or investment is offered here. Users control their own keys and assets and bear the risk of losing them. A counsel opinion is for later and has not been obtained; nothing in this file is a legal opinion, regulatory determination, or promise of legal compliance.

## L11A — Plain source scrutiny; ESTP9 separate

Published source is available for plain source scrutiny: anyone may read and inspect it, and test it as its license permits. Scrutiny, comments, or the absence of reported problems are not an audit, certification, endorsement, or guarantee. ESTP9 is separate from this product and these terms: it is a separate program or track with its own terms if any, and taking part or not taking part in ESTP9 does not change rights under this file and does not imply that this software is audited, safe, or endorsed.

## L12A — Bounded operations; withdraw and export always

Bounded operations: the operator may set reasonable rate, size, availability, abuse, security, legal-compliance, and capacity limits on off-chain services, change them prospectively, and suspend abusive off-chain access. Those limits must not trap user assets or data: withdraw and export remain available. A path for users to withdraw self-custodied assets and export their data and any keys they hold remains available even if other off-chain features are limited, suspended, or shut down, subject only to valid legal process, the operation of the relevant chain or network, and the user having their keys and credentials. On shutdown of an off-chain service, the operator will give reasonable notice and an export window where practicable. Because the operator has no custody under L10A, it cannot withdraw assets for a user who has lost their keys.


## R4 - Governing law

California is the governing-law state (R4). Counsel will set venue and arbitration later; venue and arbitration are not chosen yet. This records the governing-law state only; it does not choose a venue, court, or arbitration forum, and counsel must set those before launch.

## Still open


## AF1A / AF2C record — 2026-12-28

- **AF2C — counsel after audit, California law:** counsel engagement follows the audit. Governing law is the laws of the State of California (consistent with R4 above); exact venue/forum and any arbitration terms remain for counsel to set before launch. This record does not authorize counsel contact, and no counsel opinion has been obtained.
- **AF1A — freeze, auditor contact held:** WOTS `main` HEAD `307d11b` is the frozen source reference for audit scoping, as recorded in `docs/AUDIT-LEGAL-PREP.md`. Auditor contact is held, and no code change that breaks the freeze is authorized; documentation-only records such as this one may be added.
- **Holds unchanged:** no contact, deployment, gas use, signing, spending, or Tim release is authorized by AF1A or AF2C.
