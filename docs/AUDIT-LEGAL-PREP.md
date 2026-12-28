# Independent Audit + Legal Preparation Pack — wots-post-quantum-evm-wallet

**Status: PREP ONLY — ready for Mr Redd approval. Do not send, commission, spend, deploy, sign, or release on the basis of this document.**

- Prepared: 2026-12-27
- Repository: `web3from2distribution-source/wots-post-quantum-evm-wallet`
- Frozen source reference for scoping: `a0411833` on `main` (verify again immediately before any outreach; if `main` has moved, re-freeze and re-scope)
- Cross-repo references at preparation: WOTS `a0411833`, BAVIB `330c4b96`, Stork `9f51caea`, Bolted Audio current `main` verified as `988afe48`
- Current public status claims to preserve until independently verified: `NOT_DEPLOYED` / `NOT_AUDITED` where the repository states them; no safety, custody, post-quantum, storage, refund, tax, privacy, or legal-compliance claim is approved by this pack.

## 1. Scope snapshot for this repository

- Contracts: `src/DBPreceptPQWallet.sol`, `src/DBPreceptPermitRegistry.sol`, `src/WOTSVerifier.sol`, `src/WalletDeployer.sol`, `src/RegistryDeployer.sol`, plus deployment scripts (review only, do not broadcast).
- Audit focus: WOTS+ checksum/one-time rotation, ERC-4337 validation, permit cap/expiry/revocation/asset binding, stuck-operation recovery, issuer/recovery powers, immutability/no-pause claims, legacy-factory separation.
- Legal focus: custody/no-admin and post-quantum exact claims, storage price/refund/tax wording, governing law/venue.

Out of scope for the first engagement unless Mr Redd adds it in writing: deployment, mainnet/testnet transactions, gas, signing, key ceremonies with real keys, Tim release, marketing claims approval, token issuance advice, and contacting any party listed below.

## 2. Independent smart-contract auditor shortlist (live-checked 2026-12-27)

Pricing note: no audit price was published on the official pages checked below, so no price is quoted here. Ask each finalist for fixed fee vs. day rate, team size/seniority, start date, duration, retest inclusion, and report-publication terms.

| Candidate | Source | Scope fit | Contact route (do not use yet) | Published pricing |
|---|---|---|---|---|
| Trail of Bits | https://trailofbits.com/services/software-assurance/ and https://trailofbits.com/contact/ | Strong for cryptography-adjacent review, EVM contracts, application security, and threat modelling; good candidate for WOTS+/permit logic plus off-chain signing ceremony review. | Official contact page. | Not published on checked pages. |
| OpenZeppelin | https://www.openzeppelin.com/security-audits | Smart-contract audits; page expressly lists account abstraction, governance, DeFi, L1/L2, bridges and cross-chain. Check independence/conflicts where OpenZeppelin libraries or patterns are used. | Contact form linked from the audits page. | Not published on checked page. |
| Cantina / Spearbit | https://cantina.xyz/ and https://spearbit.com/ | Private audits by senior researchers and public audit competitions; useful as a second, adversarial review after a private audit, not as the only review. | "Get an audit" / contact route on the official sites. | Not published on checked pages. |
| Zellic | https://www.zellic.io/ | Smart-contract and broader security audits, including cryptography-heavy systems; ask for named WOTS/hash-based-signature and ERC-4337 experience. | Contact route on official site; verify any email address on the site before sending. | Not published on checked page. |
| ChainSecurity | https://www.chainsecurity.com/ | Smart-contract audits and security tooling; ask about account abstraction, permit registries, and formal/specification review. | Contact route on official site. | Not published on checked page. |
| Cyfrin | https://www.cyfrin.io/ | Smart-contract audits, formal verification, audit contests and monitoring; possible bundle or contest second pass. | Official site contact route (site lists contact@cyfrin.io). | Not published on checked page. |
| Certora | https://www.certora.com/ | Formal verification / prover-based specification checking as an add-on for permit invariants, one-time-key rotation, caps, expiry, revocation and asset binding; not a substitute for manual audit. | Official site contact/demo route. | Not published on checked page. |
| ConsenSys Diligence | https://consensys.io/diligence | Ethereum-focused smart-contract audits and security tooling; check conflicts and current availability. | Official Diligence contact route. | Not published on checked pages. |

Recommended sequence for Mr Redd to approve or amend: (1) one private manual audit with cryptography competence, (2) formal/specification review of the highest-value invariants, (3) fixes + retest on a new frozen hash, (4) only then consider a public contest/bug bounty. Do not launch a contest on code that has not had a private review.

## 3. Crypto / legal counsel shortlist (live-checked 2026-12-27)

No counsel pricing was published on the official pages checked, so none is quoted. Ask for conflicts clearance first, then hourly rates by timekeeper, capped-fee options for the issue list in section 5, staffing, and whether advice can be split into (a) crypto/custody/claims, (b) privacy/biometric/State ID, and (c) copyright/DMCA/music/storage consumer terms.

| Candidate | Source | Scope fit | Contact route (do not use yet) | Published pricing |
|---|---|---|---|---|
| DLx Law PLLC | https://www.dlxlaw.com/ | Boutique digital-assets/AI/finance law; site says partners have been lead counsel on 150+ crypto launches and work spans regulatory, corporate, commercial, product, finance and tax. Good first conflicts/regulatory screen. | contact@dlxlaw.com as listed on official site; site says include full legal names of the client and adverse parties for conflicts. | Not published on checked page. |
| Fenwick | https://www.fenwick.com/industries/blockchain | Blockchain/cryptocurrency plus technology, privacy, IP, payments and consumer-facing product counsel; strong where crypto, privacy and platform terms overlap. | Practice contacts / firm contact route linked from official page. | Not published on checked page. |
| Cooley | https://www.cooley.com/services/industry/blockchain-technology-tokenization | Blockchain/tokenization, digital-asset regulatory, custody, market infrastructure and technology transactions; ask specifically about non-custodial wallet/permit models and claims substantiation. | Practice contacts / firm contact route linked from official page. | Not published on checked page. |
| Anderson Kill | https://andersonkill.com/industry-groups/digital-assets-blockchain-technology/ | Digital assets/blockchain plus privacy, IP, technology, media and insurance-recovery depth; useful if DMCA/uploader, biometric and crypto issues are briefed together. | Practice contacts / firm contact route linked from official page. | Not published on checked page. |
| Loeb & Loeb | https://www.loeb.com/en/services/practices/privacy-security-and-data-innovations | Privacy/security/data, with related Digital Assets & Blockchain and Entertainment, Music & Sports practices listed on the same page; strong candidate for biometric/State ID privacy + music copyright/DMCA + platform terms. Key contact shown: Jessica B. Lee, +1.212.407.4073. | Key contact / Contact Us route on official page. | Not published on checked page. |

Independence/conflicts checks for both lists: prior work for any founder, investor, bundler, storage provider, token issuer, marketplace, or adverse claimant; financial interest in any audited token/protocol; whether the auditor also sells remediation, monitoring, custody, or listing services that could bias findings; and whether counsel can act in the chosen governing-law jurisdiction or must refer local counsel.

## 4. Draft RFP / outreach — DO NOT SEND without Mr Redd approval

### 4.1 Auditor RFP (attach after approval)

Subject: Request for proposal — independent audit of frozen EVM wallet/permit/storage source (prep, no deployment authorized)

1. **Engagement:** Independent security audit of the frozen commits listed in section 1 (WOTS `a0411833`, BAVIB `330c4b96`, Stork `9f51caea`, Bolted Audio `988afe48`), or a re-frozen successor hash agreed in writing before work starts. State exactly which repositories/contracts are in scope and which are excluded.
2. **Questions to answer:** WOTS+ one-time-key reuse/rotation and checksum correctness; ERC-4337 `validateUserOp` and EntryPoint v0.7 assumptions; permit cap/expiry/revocation/asset-binding/nonce replay; issuer, recovery, guardian and admin powers (including any power that contradicts a "no-admin" claim); reentrancy, token/NFT quirks, batch/atomicity, stuck-operation recovery, factory/deployer wiring, upgrade/immutability, storage-payment accounting, refund/renewal arithmetic, access control, denial of service and gas griefing; off-chain signing ceremony, key-file handling and biometric-presence assumptions where they affect on-chain authorization.
3. **Method:** Manual review, threat model, invariant/specification list, fuzz/property and formal checks where proportionate, dependency and compiler review, and review of deployment scripts without broadcasting anything.
4. **Deliverables:** Severity-rated findings with proof-of-concept or precise code references, false-positive disposition, remediation guidance, retest report on a named fix hash, residual-risk statement, and a public summary the project may quote verbatim. No "safe", "audited therefore secure", or post-quantum marketing claim beyond the exact scope examined.
5. **Commercials to quote:** Fixed fee and day rate, team names/seniority, earliest start, duration, retest window and price, report-publication and embargo terms, confidentiality/NDA, liability cap, governing law/venue for the engagement, conflicts declaration, and any token/financial interest.
6. **Constraints:** No deployment, gas, signing with real keys, mainnet/testnet value transfer, or contact with users. Read-only repository access unless Mr Redd approves otherwise.

### 4.2 Short outreach email (auditor or counsel)

> Subject: Conflicts check and proposal request — independent audit/legal review (frozen source, prep only)
>
> Hello [name/team],
>
> We are preparing an independent [smart-contract audit / legal review] of frozen, currently undeployed EVM wallet, permit, information-bank and audio-platform source. Before sharing materials, please confirm conflicts and the correct contact. If clear, we will send a short RFP/issue list covering scope, frozen commit hashes, deliverables, timetable, retest/publication terms, and fee structure. No deployment, spending, or engagement is authorized by this inquiry.
>
> Please reply with: conflicts status, proposed team, earliest availability, fee basis, and any information you need for a capped quote.
>
> [Name, entity, jurisdiction, phone — to be completed by Mr Redd]

### 4.3 Evaluation scorecard

Score each reply on: named senior reviewers and relevant WOTS/ERC-4337/permit/biometric/DMCA experience; independence and conflicts; method (manual + invariants/formal where apt); retest and publication terms; timetable; fixed/capped price; liability and governing-law terms; quality of questions asked about admin powers and exact claims. Reject any proposal that promises a clean result, a launch date, or marketing language.

## 5. Legal issue list for counsel — decisions required from Mr Redd

This is an issue list, not legal advice. Counsel should mark each item: approved wording, prohibited wording, jurisdiction-specific risk, and owner/date.

1. **Entity, governing law and venue:** Which entity contracts with users, auditors and counsel? Governing law, exclusive venue/arbitration, class-action waiver enforceability, consumer carve-outs, language, notice address, and whether terms bind permit spenders, uploaders, storage buyers and wallet owners differently.
2. **Custody / no-admin exact claims:** Map every privileged power (permit issuer issue/revoke, recovery preimage/epoch, guardian, factory/deployer, registry, fee recipient, storage operator, content moderator) against proposed claims such as "non-custodial", "no admin", "immutable", "no pause/kill switch", "only you control funds". Decide qualified wording that does not omit issuer/recovery powers. Money-transmission, custody, broker/dealer, investment-advice and sanctions/AML analysis for each flow.
3. **Post-quantum exact claims:** WOTS+ protects which authorization path only? What remains ECDSA/classical (deployment, bundler, RPC, off-chain keys, legacy factory)? Approved wording for "post-quantum", parameter/security-level claims, one-time-key reuse risk, and prohibition on implying the whole stack or legacy deployments are quantum-safe or audited.
4. **Biometric / State ID privacy:** Lawful basis and written consent/release, purpose limitation, template vs. raw image, on-device vs. server processing, retention/deletion schedule, vendor/subprocessor terms, breach duties, Illinois BIPA / Texas CUBI / Washington and other state biometric laws, State ID document handling, delayed/cancellable ID binding, presence-is-not-consent wording, accessibility and non-biometric alternatives, minors, and proof that no biometric or ID data goes on-chain (including hashes that could be linkable).
5. **Privacy generally:** Controller/processor roles, privacy notice, data inventory, wallet addresses and transaction metadata, analytics/cookies, GDPR/UK GDPR and US state privacy rights, deletion vs. immutable chain records, security program, incident response, and cross-border transfers.
6. **DMCA agent and copyright:** Register and maintain a DMCA designated agent before relying on safe harbor; notice/counter-notice workflow, repeat-infringer policy, expeditious removal, hash/blocklist governance, music rights (master, composition, performance, mechanical, sync), uploader licence grant, moral rights, AI-generated or sampled content, and who bears takedown/restoration decisions.
7. **Uploader liability:** Representations of ownership/rights, indemnity, liability caps, false-claim consequences, content moderation and illegal-content duties, Section 230 limits, child-safety/CSAM reporting, defamation/privacy torts, and evidence preservation without retaining infringing or biometric material longer than lawful.
8. **Storage / refund / tax:** Exact offer: $0.45/GB/year, size rounds up to next MB, $0.01 minimum, "no refunds; tax included", renewal from later of now or paid-through date. Counsel/tax review of consumer refund and auto-renewal law, price-change rights, service levels, data loss, termination/export, sales/VAT/GST, income/withholding/reporting for crypto payments, invoicing, chargebacks, and whether "tax included" is accurate in every jurisdiction sold into.
9. **Consumer and advertising claims:** Substantiation file for every exact claim ("bank-like", "visited not spent from", storage price, immutability, audit status, legacy addresses); dark-pattern, fee-disclosure, risk-warning, and unfair-practices review; no claim that an audit, if later obtained, guarantees safety or legal compliance.
10. **Financial / token / market issues:** Whether permits, storage credits, audio assets or any token are securities, commodities, money transmission, stored value, gambling/prize, or consumer credit; secondary transfer, royalties/resale, market manipulation, sanctions/export controls, and geo-blocking.
11. **Open source and IP:** Licence compatibility, ESTP9/engine restrictions, contributor terms, trademark/name clearance, patent risk for WOTS/permit/biometric flows, and publication of audit reports.
12. **Operations:** Key-person and succession risk, incident/disclosure playbook, bug-bounty safe harbor, responsible-disclosure contact, insurance, record retention, vendor contracts (RPC, bundler, storage, ID/biometric, hosting), and a stop-ship list if counsel or auditors find a material issue.

## 6. Approval gate

- [ ] Mr Redd approves shortlist order and any additions/removals.
- [ ] Mr Redd approves RFP/outreach text, entity name, sender, jurisdiction and conflicts information.
- [ ] Mr Redd sets budget ceiling and whether a contest/formal-verification add-on is allowed.
- [ ] Counsel confirms governing law/venue, DMCA agent, custody/no-admin wording, biometric/State ID design, storage/refund/tax wording, uploader terms and exact claims before any public launch copy changes.
- [ ] Auditor confirms frozen hash, scope exclusions, retest and publication terms before work starts.
- [ ] No contact, commissioning, spending, deployment/gas/signing, or Tim release until the relevant boxes above are checked in writing.

## Implemented 2026-12-27 — decided L1B–L5A, L7A–L12A (L6 held)

- L7A–L12A implemented 2026-12-27 in `docs/LEGAL-TERMS-PRIVACY.md`: uploader solely liable for encrypted uploads with no operator scanning and valid-legal-process-only disclosure/removal; $0.45/GB/year storage rounded up to the nearest MB with a $0.01 minimum, no refunds, taxes included, and prospective-only renewal changes; exact-claim-only plain limits; software only with no custody, yield, or token sale and counsel opinion for later; plain source scrutiny with ESTP9 separate; bounded off-chain operations with withdraw and export always available.
- L6 (DMCA) is held pending the Tim repository/direct ruling and was not implemented. No contact, spend, deploy, gas, signing, or Tim release was made in this pass.

L1B, L2B, L3A, L4A, and L5A are implemented in `docs/LEGAL-TERMS-PRIVACY.md` with a legal copy-gate test: sole proprietor Arshad Khalil Redd (dbprecept.California is the governing-law state (R4). Counsel will set venue and arbitration later; venue and arbitration are not chosen yet. Earlier undecided wording for L1–L5 is superseded by that file. L6–L12 remain open; L6 is not decided. No contacting, commissioning, spending, deploying, gas, signing, or Tim release is authorized.

## R4 governing law update

California is the governing-law state (R4). Counsel will set venue and arbitration later; venue and arbitration are not chosen yet. Legal gates must require the California governing-law statement and must not treat venue or arbitration as chosen until counsel sets them.

## AF1A / AF2C record — 2026-12-28

- **AF1A — freeze, auditor contact held:** WOTS `main` HEAD `307d11b` is the frozen source reference for audit scoping, superseding `a0411833` above for this purpose. Auditor contact is held: this record does not authorize contacting, commissioning, or sending materials to any auditor.
- **Freeze scope:** no code change that breaks the freeze. Documentation-only records such as this one may be added; any change to contracts, scripts, tests, or other code requires a re-freeze and re-scope at a new HEAD before auditor contact.
- **AF2C — counsel after audit, California law:** counsel engagement follows the audit. Governing law remains the laws of the State of California, as recorded in `docs/LEGAL-TERMS-PRIVACY.md`; exact venue/forum remains for counsel to set. This record does not authorize counsel contact.
- **Holds unchanged:** no contact, deployment, gas use, signing, spending, or Tim release is authorized by AF1A or AF2C. Status remains `NOT_DEPLOYED` and not audited.
