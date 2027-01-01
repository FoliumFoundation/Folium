# Folium

**Global ID & Genuine Portfolio — built on verified proof, not claims.**

`Folium` is an open-source (Apache-2.0), local-first, cross-platform native desktop & mobile client (`com.folium.app`, Snap `folium`, URL scheme `folium://`) under **FoliumFoundation** in the **Innvt** ecosystem. It replaces inflated resumes and unverified claims with cryptographically verifiable credentials anchored to self-sovereign keys you control.

---

## Core Capabilities

- **Self-Sovereign Global ID (`did:key`):** Constant-time RFC 8032 Ed25519 + NIST FIPS 204 ML-DSA-87 key custody sealed locally with **OWASP Argon2id (`64 MiB`, `t=3`, `p=1`, 128-bit CSPRNG salt)** + **SQLCipher `4.19.0` AES-256**, 24-word checksummed offline recovery phrase, and 2-of-3 Shamir GF(256) shard recovery.
- **Cryptographic Proof Honesty (`[U] > [T] > [A]`):** Verified issuer credentials (`[T]`, W3C Verifiable Credentials 2.0 / OpenBadges 3.0 / DigiLocker / Godha Connect Dual-Key Composite `Ed25519 + ML-DSA-87`) stay strictly isolated from peer attestations and unverified self-declared drafts (`[A]`).
- **Minimal Selective Disclosure:** Share role-tailored verifiable QR presentations exposing only requested fields — sensitive identity attributes (`aadhaarNumber`, `pan`, `rollNumber`, raw grades) remain locked off by default (`[U]`).
- **Offline Enterprise & Credential Verification Desk:** Batch candidate audit, privacy-preserving W3C Bitstring Status List v1.0 revocation verification, India DPDP Act 2023 minor `<18` `InitialsOnly` enforcement, and CLI verification (`--verify-vc <vc.json> --did-web <did.json> [--status-list <status.json>]`).
- **Post-Quantum Encrypted Backups (NSA CNSA 2.0):** WhatsApp-style backup destination choice (`This Device Only`, `Apple iCloud Drive`, `Google Drive`, `Microsoft OneDrive`, `Custom Folder`) sealed in `INNVTKE1` (`ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM`) envelopes authenticated with FIPS 204 `ML-DSA-87` (`folium-backup-v1`) and `SHA-512`.
- **22 Eighth Schedule Indian Languages + English:** Signature-preserving localized display overlays including live right-to-left (RTL) Urdu, Kashmiri, and Sindhi.

---

## Cryptographic & Security Standard (NSA CNSA 2.0)

| Domain | Standard |
| :--- | :--- |
| **Vault Key Derivation** | OWASP Argon2id (`64 MiB`, `t=3`, `p=1`, 128-bit CSPRNG salt) |
| **Local Encrypted Vault** | SQLCipher `4.19.0` (AES-256) + FTS5 |
| **Hybrid Backup Encryption** | NIST FIPS 203 `ML-KEM-1024` + `HKDF-SHA-512` + `AES-256-GCM` (`INNVTKE1`) |
| **Digital Signatures** | Constant-time RFC 8032 `Ed25519` + NIST FIPS 204 `ML-DSA-87` (`CompositeEd25519MlDsa87`) |
| **Hashing & Integrity** | `SHA-384` / `SHA-512` (plus `SHA-256` W3C artifact anchoring) |

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and release verification procedures.

---

## Repository Layout & Build Modes

```text
src/
  Folium.Core/            Domain models, W3C VC 2.0 & Composite Ed25519+ML-DSA-87 crypto/verifiers, 23 languages
  Folium.Infrastructure/  Argon2id SQLCipher vault, CNSA 2.0 INNVTKE1 backup service, Wave 33 onboarding coordinator, local memory bridge
  Folium.UI/              Avalonia cross-platform Sovereign Verified Teal Glassmorphism UI & Wave 33 onboarding overlays
  Folium.Desktop/         macOS, Windows, and Linux desktop host & --verify-vc CLI
  Folium.iOS/             iOS / iPadOS application head
  Folium.Android/         Android application head (16 KB ELF page aligned)
tests/
  Folium.Architecture.Tests/  Governance, WCAG AA/AAA, Argon2id, CNSA 2.0 & boundary guards
  Folium.Core.Tests/          RFC 8032, W3C VC 2.0, Composite PQC, Argon2id vault & Wave 33 backup tests
  Folium.UI.Tests/            Headless Avalonia Retina 2x parity & Wave 33 lifecycle tests
```

`Directory.Build.props` and `Directory.Packages.props` enforce deterministic 3-mode builds (`OpenSource`, `OfficialPackage`, `LocalSource`). Public CI and open-source contributors default to `InnvtFrameworkMode=OpenSource` consuming Apache-2.0 `Innvt.Framework.Contracts*` packages (`Folium.Core` + Wave 33 onboarding/backup/Argon2id modules compile standalone without proprietary SDK dependencies).

---

## License & Third-Party Notices

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
