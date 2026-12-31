# crypto-lab-pq-rotation

## What It Is

`crypto-lab-pq-rotation` is a browser-based interactive planner for post-quantum cryptography migration, focused on real deployment operations rather than algorithm theory. It models the end-to-end transition from cryptographic inventory through hybrid deployment to pure PQC in a five-phase program.

A numbered **exhibit strip** below the hero links to each exhibit in page order. The exhibit headings carry the causal spine — urgency justifies the hybrid fix, the fix has a size cost, deadlines sequence the work, and staged rotation ships it. Jargon (HNDL, composite signatures, canary) is glossed in one plain sentence on first use, in the same style as the Mosca card.

The demo includes:

- **Q-Day** is the assumed year when a quantum computer can compromise a deployed public-key system in practice. Fault tolerance controls errors, but a reliable machine can still be too small or slow. A vendor’s release date alone cannot set the CRQC year.
- An interactive **Mosca's-inequality** model (X + Y > Z) with adjustable CRQC year and migration time. Its worked example is selected only from inventory entries with an explicit classical key-establishment or public-key encryption algorithm. The HNDL planning score is a modeled threshold, not observed interception or actual decryption.
- Composite-style hybrid certificate models with classical + PQ signatures (ECDSA-P256 + ML-DSA-65) and **mandatory AND verification**. The signed body is JSON; the X.509 envelope size is modeled, while key and signature sizes are measured. This does not implement DER X.509 certificates, the IETF composite-signature wire format, or ITU-T Catalyst/MCA alternative-signature extensions. To-scale stacked bars show the envelope, public keys, and signatures.
- A **tamper lab** on the real certificate: forge the classical signature, the PQ signature, or the body and watch verification react live. A **certificate-structure diagram** (Body → SHA-256 hash → {classical sig, PQ sig} → combined signature result) turns the affected block red and shows the actual flipped hex byte before/after — showing that this model requires both signatures to verify. This is one step of certificate processing, separate from deciding whether to trust the issuing path or identity.
- A timeline engine that aligns migration actions with major scoped policy/guidance/planning profiles (CNSA 2.0, EU NIS, UK NCSC, Australia ASD, Germany BSI, Canada CCCS). Each phase bar is a **self-explaining count** (how many inventory items are due by today) with one concrete example action and its planned date; the Doom Meter numbers are traced back to separately labeled guidance or model-choice planning dates.
- A rolling key rotation simulator with canary deployment, monitoring windows, staged rollout, and automatic rollback, visualized as a **fleet dot grid** that recolours classical → hybrid as stages roll out, highlights the single canary, and reverts to classical on an injected-failure rollback.
- An **in-browser verification suite** that runs the lab's own cryptographic self-tests so you can confirm none of the results are faked.
- An **"About this demo"** fold at the bottom with a greenfield PQ-aware architecture example, accessibility notes, and links to companion labs.

It uses real cryptographic primitives:

- ECDSA-P256 from `@noble/curves`
- ML-DSA-65 from `@noble/post-quantum`

Primitive key and signature sizes are measured in the browser. Displayed certificate envelopes and combined certificate totals are modeled. A classical ECDSA-P256 leaf certificate is ~1.2 KB; the hybrid equivalent is ~6.5 KB (≈5.4× larger), and the cryptographic material alone — public key plus signature — grows roughly 55× once ML-DSA-65's 1,952-byte key and 3,309-byte signature are added. This makes the size and operational tradeoffs of hybrid deployment concrete rather than asserted.

## When to Use It

Use this project when you need to:

- Plan an organization-wide PQC migration roadmap with concrete phases and dependencies.
- Explain why hybrid deployment is the practical transition model before pure PQC.
- Teach operational realities: root CA rotation, HSM/KMS readiness, rollback planning, and monitoring coverage.
- Compare guidance and planning timelines across jurisdictions.
- Prototype crypto-agile architecture decisions for new systems.
- Do NOT use this as a production PKI or key-management platform — it is an educational planning tool, not a CA product.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-pq-rotation](https://systemslibrarian.github.io/crypto-lab-pq-rotation/)**

The planner walks a five-phase PQC migration program end to end: an interactive Mosca's-inequality model, an executable dual-signature JSON teaching model (ECDSA-P256 + ML-DSA-65) with a tamper lab that forges the classical signature, the PQ signature, or the body, a scoped guidance/planning timeline engine spanning CNSA 2.0 and other jurisdictions, a rolling key-rotation simulator with canary rollout and automatic rollback, an in-browser cryptographic self-test suite, and an inventory/readiness dashboard. Primitive key and signature sizes are measured in the browser. Displayed certificate envelopes and combined certificate totals are modeled.

## What Can Go Wrong

- **Compatibility downgrade.** Adding an alternative PQ signature does not protect a client that still accepts a traditional-only replacement after a classical CA key is compromised. [Strenzke, ePrint 2026/2297 (approved October 4, 2026)](https://eprint.iacr.org/2026/2297) analyzes ITU-T Catalyst/MCA extensions and demonstrates this behavior in wolfSSL. This is an attack-model-conditional preprint, not a break of this lab's AND verifier. Relying-party policy must require the intended PQ protection throughout the accepted path; ordinary RFC 5280 validation remains necessary.
- **Timeline optimism.** Most enterprise migrations require multi-year sequencing. Delayed starts compress risk into profile-specific planning targets.
- **Skipping crypto-agility.** Without abstraction layers and policy-driven crypto selection, migration costs explode and rollback is unsafe.
- **Partial inventory.** Teams often miss firmware signing, CA hierarchy elements, or application signing paths and discover blockers late.
- **Confusing authentication and confidentiality.** A long-lived RSA root CA or firmware signing key requires PQ migration for future authenticity but does not, on its own, let an attacker decrypt previously recorded traffic. The inventory separately records example X25519 key exchange for TLS, ECDH-P256 for VPN, and RSA encryption for S/MIME. Listed signature algorithms cannot establish HNDL exposure by themselves. [NIST IR 8547 final report, §§3–3.1.3 (27 October 2026)](https://csrc.nist.gov/pubs/ir/8547/final) distinguishes code signing/authentication from confidentiality-bearing key establishment. The sample algorithms and CRQC/migration years are teaching assumptions; an actual migration assessment must inventory deployed key exchange and encryption choices.
- **Root CA drag.** Root trust anchors are long-lived and distributed across many trust stores; rotating them is a slow, high-coordination process.
- **Vendor asymmetry.** Some suppliers have clear PQ roadmaps; others do not. Migration is only as fast as the slowest dependency.
- **Capacity and size effects.** Hybrid and PQ artifacts are larger, affecting TLS handshake behavior, CT logging, and constrained network paths.
- **Weak observability.** If you cannot measure algorithm usage by traffic and endpoint class, governance reporting is unreliable.

## Real-World Usage

The migration framework represented here aligns with published guidance from:

- NSA CNSA 2.0 (September 2022 release, December 2024 update)
- NIST NCCoE Migration to PQC project materials
- EU NIS Cooperation Group PQC roadmap (June 2025)
- UK NCSC post-quantum migration guidance (2025)
- Germany BSI: joint European statement "Securing Tomorrow, Today: Transitioning to Post-Quantum Cryptography" (November 2024; edition hosted by BSI dated 27 June 2025)
- Australia ASD Information Security Manual
- Canada CCCS PQC roadmap (June 2025)
- ETSI CYBER quantum-safe guidance

**Standards reviewed 10 November 2026:** [RFC 10073](https://www.rfc-editor.org/info/rfc10073/) (November 2026, Proposed Standard) now specifies Composite ML-DSA for X.509. This demo signs a JSON body and models the X.509 envelope; it does not implement DER certificates, the RFC wire format, or CMS, and does not claim RFC conformance. The visible certificate exhibit makes the same distinction.

**Standards reviewed 15 November 2026:** the [BSI's post-quantum cryptography page](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Quantentechnologien-und-Post-Quanten-Kryptografie/quantentechnologien-und-post-quanten-kryptografie_node.html) states that "Together with partners from 17 other European states, the BSI published a joint-statement on Post-Quantum Cryptography in November 2024", since signed by partners from three more states; the edition it hosts is dated 27 June 2025. An earlier edition of this README dated the BSI guidance October 2024, which matches no BSI publication; the Germany BSI planning milestone now carries the November 2024 publication month, normalized to month end. The profile's later milestones remain planner model choices.

The implementation reflects real migration patterns used by large enterprises and public-sector organizations: inventory first, hybrid rollout, monitored phased rotation, rollback-safe operations, and eventual classical retirement under compliance timelines.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-pq-rotation
cd crypto-lab-pq-rotation
npm install
npm run dev
```

## Further reading

The reading section is visible outside `<main>`, before the footer. This list and
the page use the same citation data. DOI metadata and editions were checked on
**21 December 2026 UTC**; existing policy interpretations and scientific review
dates are unchanged.

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Quantum attack on the classical keys.** Peter W. Shor. Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer. SIAM Journal on Computing 26(5), 1997, pp. 1484-1509. [doi:10.1137/s0097539795293172](https://doi.org/10.1137/s0097539795293172). Gives polynomial-time quantum algorithms for factoring and discrete logarithms, the basis of the attack a CRQC would run on the RSA and elliptic-curve keys in this lab's inventory; the CRQC year on the Mosca slider is the assumed year such a machine exists.
- **Origin of the Mosca inequality.** Michele Mosca. Cybersecurity in an Era with Quantum Computers: Will We Be Ready? IEEE Security & Privacy 16(5), 2018, pp. 38-41. [doi:10.1109/msp.2018.3761723](https://doi.org/10.1109/msp.2018.3761723). Bases the quantum-risk assessment on three quantities: the security shelf life of the information, the time needed to migrate, and the time left before quantum computers break the security. They are the X, Y and Z of the inequality the inventory exhibit evaluates.
- **Signature exposure: harvest now, forge later.** Konstantinos Karagiannis. Harvest-Now, Forge-Later: Classical Trust Ends at Removal, Not Adoption. arXiv preprint 2612.11354, 2026. [doi:10.48550/arxiv.2612.11354](https://doi.org/10.48550/arxiv.2612.11354). Argues that once a CRQC exists, signatures can be forged under classical trust anchors that verifiers still accept, so signature migration should be measured by removing those anchors, not by adopting new ones; this is the forgery risk the inventory exhibit keeps apart from HNDL, and the fleet rotation's last step, retiring the classical-only certificates, is that removal.
- **Inventory and migration planning.** Dustin Moody, Ray Perlner, Andrew Regenscheid, Angela Robinson, David Cooper. Transition to Post-Quantum Cryptography Standards. NIST IR 8547, National Institute of Standards and Technology, 2026. [doi:10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547). The final report provides the transition context for the inventory and planning exhibits.
- **Hybrid certificate: PQ signature.** National Institute of Standards and Technology (US). Module-lattice-based digital signature standard. FIPS 204, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204). Defines ML-DSA, the PQ signature component used by the demo.
- **X.509 certificate context.** D. Cooper, S. Santesson, S. Farrell, S. Boeyen, R. Housley, W. Polk. Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile. RFC 5280, RFC Editor, 2008. [doi:10.17487/RFC5280](https://doi.org/10.17487/RFC5280). Specifies X.509 certificates and certification-path validation.
- **Composite ML-DSA certificate format.** M. Ounsworth, J. Gray, M. Pala, J. Klaußner, S. Fluhrer. Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure. RFC 10073, RFC Editor, 2026. [doi:10.17487/RFC10073](https://doi.org/10.17487/RFC10073). Compare its certificate encoding with this demo’s JSON illustration.
- **Downgrade of separable hybrid certificates.** Taesung Kim, Boheung Chung, Keonwoo Kim, Yousung Kang. Classical Acceptance Is Not Hybrid Authentication: Validation Policy and Lifecycle Management of Hybrid X.509 Certificates in Deployed Open-Source Stacks. arXiv preprint 2607.20800, 2026. [doi:10.48550/arxiv.2607.20800](https://doi.org/10.48550/arxiv.2607.20800). Tests eight open-source path-validation stacks and finds that, on their default paths, destroying the post-quantum evidence in a separable hybrid certificate while leaving the classical evidence valid changed no verdict; the tamper lab's Forge PQ sig button shows the opposite outcome under this model's AND verification.

<!-- END GENERATED FURTHER READING -->

The IR 8547 citation follows all five authors on NIST's official final PDF title
pages and landing page. Crossref currently lists only Andrew Regenscheid; both
bylines are preserved in the [verification record](docs/doi-verification.json).
RFC 10073 matches catalog CL30824 by title, year and official RFC URL; the catalog's
DOI cell is empty, so its DOI was verified with the publisher and Crossref. This
bibliographic update does not complete the full literature/Accuracy rollout pass.

The existing policy-output snapshot hashes are preserved. The new bibliography
has independent exact-copy and DOI checks before exclusion from the legacy
snapshot; reading also stays visible after dashboard updates at three widths.
Validation passed 66 unit tests and 43 browser tests.

The shared JSON reading data also lets `reading:check` run on Node 20.19.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Harvest Timeline](https://systemslibrarian.github.io/crypto-lab-harvest-timeline/)
- [Hybrid Sign](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/)
- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [PQ Families](https://systemslibrarian.github.io/crypto-lab-pq-families/)
- [PQ TLS Handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Milestone provenance (12 October 2026)

The visible planner separates published source milestones from its derived phase dates and adjustable assumptions. [ASD guidance, reviewed 22 September 2025](https://www.cyber.gov.au/publication/planning-for-post-quantum-cryptography), recommends a refined plan by end 2026, transition commenced by end 2028, and completion by end 2030. [Canada ITSM.40.001, 23 June 2025](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001), covers federal non-classified IT: April 2026 initial planning and annual reporting, end-2031 high-priority migration, end-2035 remaining migration. Its 2028 hybrid pilot is a planner assumption, not a published requirement. [UK NCSC, 20 March 2025](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines), supplies 2028/2031/2035 indicative horizons; the added 2030 pilot remains a model choice.

Source dates retain their year/month precision; period-end normalization supports arithmetic without inventing official day-level deadlines. Editing model choices leaves the source milestone table unchanged. CNSA applies to National Security Systems, not all organisations; its category mapping, and unverified EU/BSI dates, are conservatively labeled planner assumptions. These educational phase counts and hybrid/50% checkpoints are not legal-compliance assessments.

## US federal non-NSS source profile

The live demo adds a separate scope/purpose check for [EO 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/) (22 June 2026) and [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) (24 June 2026). It separates the prioritized key-establishment and signature targets, retains the authoritative relative plan deadline alongside UTC calendar arithmetic, and excludes NSS/private-sector fixtures from those targets. The scope check does not convert the illustrative phase planner into a compliance engine.

## Official guidance — 3 December 2026

*Classification: official guidance · revision published later in December.*

- **Non-NSS (NIST).** The [NIST statement of 3 December 2026](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) says organizations should “aggressively accelerate” their planned post-quantum transition, prioritizing high-risk and critical applications and systems, and that NIST would soon release a revised, more aggressive deprecation timeline. NIST also says it remains confident in the security of its post-quantum standards. The statement itself sets no dates and does not mention IR 8547; the 30 December section below gives the dates that followed. The EO 14412 and OMB M-26-15 targets in the scope check are unchanged.
- **NSA advisory (CNSA 2.0 for NSS).** The [NSA release of 2 December 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) and its advisory *Immediate Actions to Push Toward Post-Quantum* (CSA PP-26-4956) list interim steps, such as a cryptographic inventory and TLS and signing updates, to take as part of an organization’s planned, coordinated post-quantum transition; the advisory names CNSA 2.0 as the post-quantum guidance specific to National Security Systems and sets no new deadline. That NSS-specific guidance is not applied to the non-NSS targets.

## Official guidance — 30 December 2026

NIST published the revised timeline. Its [transition page](https://csrc.nist.gov/projects/crypto-transitions) says that its dates supersede the transition guidelines in SP 800-131A and IR 8547. Elliptic curves smaller than 384 bits, including P-256 and Ed25519, are deprecated now and disallowed after 2027, except to verify signatures and recompute keys for information already protected. RSA, P-384 and P-521 are deprecated after 2028. NIST plans to disallow quantum-vulnerable public-key algorithms generally after 2032. The same day, a [joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) from ODNI, ONCD, NSA, CISA and NIST listed DSA, deprecated Diffie–Hellman groups and pairing-based cryptography as the most vulnerable, to be mitigated immediately. The EO 14412 and OMB M-26-15 targets that this scope check returns are separate and unchanged.

## Research update — 28 October 2026

[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) was published as a final report on 27 October 2026. The source-policy profile now identifies IR 8547 as final while retaining the separate EO/OMB scope and earlier federal targets. NIST replaced that report's transition dates on 30 December 2026; see above.
