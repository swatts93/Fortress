# Google Play listing: Fortress Crypt

Text and answers to paste into Play Console. Everything here describes what the app actually does.
Play's policies forbid misleading claims, so avoid adding words like "unbreakable" or "military-grade".

## App details

| Field | Value |
|---|---|
| App name (max 30) | `Fortress Crypt` |
| Package name | `com.fortresscrypt.app` (permanent once uploaded) |
| App or game | App |
| Free or paid | Free |
| Category | Tools |
| Contact email | admin@fortresscrypt.com |
| Website | https://fortresscrypt.com |
| Privacy policy | https://code.fortresscrypt.com/privacy.html (live once this branch is merged to `main`) |

### Short description (79 of 80 characters)

```
Encrypt files and messages on your phone. No account, no Internet, no tracking.
```

### Full description (max 4,000 characters)

```
Fortress Crypt keeps your private files and messages encrypted, entirely on your phone. There is no account to create and nothing to sign in to: the app doesn't even have permission to use the Internet.

WHAT YOU CAN DO
• Keep a private vault: store documents, photos, scans and notes in an encrypted vault that opens with your master password or, if you choose, your fingerprint or face.
• Encrypt any file: turn it into a .fortress file you can keep in cloud storage, email or copy to a USB drive. Only someone with the password can open it. The original isn't changed.
• Encrypt messages: turn text into a FORTRESS: message you can paste into any chat or email app, and decrypt the ones you receive.
• Open .fortress files from email attachments, your Files app, or by sharing them to Fortress from another app.
• Work across devices: files made here open with the Fortress Crypt 2.x command-line tool on a computer, and the other way round.

HOW IT PROTECTS YOU
• Six layers of encryption: Camellia-256, ChaCha20-Poly1305 and AES-256-GCM, applied twice with independent keys.
• Memory-hard key derivation (Argon2id and scrypt) makes guessing passwords slow and expensive. Choose from four security levels to match your phone's memory.
• Tamper detection: every file is authenticated. A file that has been changed is refused instead of opened.
• Optional post-quantum protection: encrypt for someone's ML-KEM-1024 key, so opening the file needs both the password and their secret key.
• Trap codes: extra codes a file asks for after the password. Entering a wrong one can permanently destroy the file.
• Duress password: a second password that opens a harmless decoy file instead of the real one.

PRIVACY BY DESIGN
• No account, no ads, no analytics, no tracking.
• No Internet permission: the app cannot send your data anywhere.
• Your vault is excluded from cloud backups and device transfers.
• Screenshots and the recent-apps preview are blocked by default.
• Biometric unlock uses your phone's secure hardware. Your fingerprint or face data never reaches the app.
• Open source (AGPL-3.0): https://code.fortresscrypt.com

PLEASE NOTE
There is no password recovery. If you forget your master password or a file's password, no one, including us, can open it. Keep backups of files that matter.
```

## Graphics (in this folder)

| Asset | File | Play requirement |
|---|---|---|
| App icon | `icon-512.png` | 512 × 512, 32-bit PNG, ≤ 1 MB |
| Feature graphic | `feature-graphic-1024x500.png` | 1024 × 500, JPEG or 24-bit PNG (no alpha) |
| Phone screenshots | `screenshots/1-vault.png` … `8-locked.png` | 2–8 images, JPEG or 24-bit PNG (no alpha), 1080 × 1920 here |

The screenshots are captured from the real app by the automated UI test, using sample file names.
To regenerate them, run `FORTRESS_SCREENSHOTS=/some/folder ./gradlew :app:testDebugUnitTest --rerun-tasks`.
The test writes 1080 × 1920 PNGs with an alpha channel, so flatten them to RGB before uploading.

## App content (Policy → App content)

| Section | Answer |
|---|---|
| Privacy policy | https://code.fortresscrypt.com/privacy.html |
| Ads | No, the app does not contain ads |
| App access | All functionality is available without special access (no login) |
| Content rating | Category: *Utility, Productivity, Communication or Other*. Answer **No** to the violence, sexuality, language, controlled substance and gambling questions. The app has no in-app chat or user-to-user features: users copy encrypted text into other apps themselves. |
| Target audience | Recommended: **18 and over** only. This keeps the app out of the Families programme, which has extra requirements. |
| News app | No |
| Government app | No |
| Financial features | None |
| Health | None |
| Advertising ID | No. The app does not declare the `AD_ID` permission; checked in the merged release manifest. |

### Data safety

- **Does your app collect or share any of the required user data types?** **No.**
  Google counts data as "collected" only when it leaves the device. Fortress has no Internet permission, and the vault, settings and keys stay in the app's private storage.
  Files leave the device only when the user shares or saves them through Android's share sheet or file picker. That is a user-initiated action, and the app sends nothing itself.
- Because nothing is collected, the questions about encryption in transit and deletion requests don't apply.

### Permissions the app declares

| Permission | Why |
|---|---|
| `USE_BIOMETRIC` (and `USE_FINGERPRINT`, added by AndroidX for older Android versions) | Optional fingerprint or face unlock of the vault |
| `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | Added by AndroidX Core; internal to the app |

No location, contacts, camera, microphone, storage or Internet permissions are requested.
Files are reached only through the files the user picks or shares (the Storage Access Framework), so no storage permission is needed.

## Encryption and export rules

Fortress Crypt is encryption software distributed worldwide. Google Play makes you, the developer, responsible for complying with export laws, including the U.S. Export Administration Regulations (EAR).
Rules for publicly available, open-source encryption software differ from those for closed-source products, and some cases need a notification to the U.S. government.
**Check this with a qualified export-compliance adviser before the production release.** This document doesn't give legal advice.

## Before production

- New personal developer accounts must run a closed test with at least **12 testers for 14 continuous days** before Play allows a production release. Google says this applies to personal accounts created after 13 November 2023. Your Play Console dashboard shows whether it applies to you.
- New apps must target a recent Android API level. This build targets API 36, which is the Play requirement for new apps and updates from 31 August 2026.
