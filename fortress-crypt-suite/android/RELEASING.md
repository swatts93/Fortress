# Releasing Fortress Crypt for Android

GitHub Actions builds and signs the Play Store bundle (`.aab`).
You create the **upload key** once, on your own computer, and give it to GitHub as encrypted secrets.
The key never goes into the repository and never leaves GitHub's secret store except inside the build job, which deletes it when it finishes.

Google Play then re-signs the app with its own **app signing key** (Play App Signing, required for new apps).
Your key is only the *upload* key, so if it is ever lost or leaked Google can replace it (see the end of this page).

---

## One-time setup

### 1. Create the upload key (on your computer)

You need `keytool`, which comes with any Java 17+ JDK. Android Studio ships one in its `jbr` folder.

```sh
keytool -genkeypair -v -storetype PKCS12 -keystore fortress-upload.jks \
  -alias upload -keyalg RSA -keysize 4096 -validity 10000
```

- It asks for a password and your name or organization. Use a long, unique password and keep it in your password manager.
- With PKCS12 keystores the **key password is the same as the keystore password**.
- `-validity 10000` is about 27 years, which is well past Google's minimum.

Back up `fortress-upload.jks` and its password somewhere safe and offline, such as your password manager's file attachments. **Do not commit it**: `.gitignore` already ignores `*.jks` and `*.keystore`.

Write down the key's SHA-256 fingerprint so you can check builds against it later:

```sh
keytool -list -v -keystore fortress-upload.jks -alias upload | grep SHA256
```

### 2. Merge this branch into `main`

The "Run workflow" button only appears once `.github/workflows/android.yml` is on the default branch.
Merging also publishes `privacy.html` at <https://code.fortresscrypt.com/privacy.html>, which Play needs as the privacy policy URL.

### 3. Create the `play-release` environment and add four secrets

In GitHub, open **swatts93/fortress → Settings → Environments → New environment**:

1. Name it `play-release` (exactly).
2. Under **Deployment branches and tags**, choose **Selected branches and tags**, then add the rule `main`.
   Only builds from `main` can then use the key.
3. Under **Environment secrets**, add each of these with **Add environment secret**:

| Secret name | Value |
|---|---|
| `ANDROID_UPLOAD_KEYSTORE_BASE64` | The keystore file, base64-encoded (see below) |
| `ANDROID_UPLOAD_STORE_PASSWORD` | The keystore password |
| `ANDROID_UPLOAD_KEY_ALIAS` | `upload` |
| `ANDROID_UPLOAD_KEY_PASSWORD` | The same password again (PKCS12 uses one password) |

To base64-encode the keystore:

- **macOS:** `base64 -i fortress-upload.jks -o fortress-upload.b64`
- **Linux:** `base64 -w0 fortress-upload.jks > fortress-upload.b64`
- **Windows (PowerShell):**
  `[Convert]::ToBase64String([IO.File]::ReadAllBytes("$PWD\fortress-upload.jks")) | Set-Content -NoNewline fortress-upload.b64`

Open `fortress-upload.b64`, copy all of it into the secret, then **delete `fortress-upload.b64`**.

If you use the GitHub CLI, you can skip the clipboard entirely:

```sh
gh secret set ANDROID_UPLOAD_KEYSTORE_BASE64 --env play-release --repo swatts93/fortress < fortress-upload.b64
```

---

## Each release

1. If the version users see should change, edit `versionName` in `app/build.gradle.kts` and merge to `main`.
   You don't need to touch `versionCode`: the workflow sets it from the run number, so it always goes up.
2. Go to **Actions → Android → Run workflow**, choose branch `main`, tick **Build the signed Play Store bundle**, and click **Run workflow**.
3. When the run is green, open it, scroll to **Artifacts**, and download `fortress-android-<number>`. The zip holds:
   - `app-release.aab`, which is what you upload to Play.
   - `mapping.txt`, the R8 deobfuscation map. The bundle already embeds it. Keep this copy in case Play Console asks for it to make crash reports readable.
4. In the run log, the step **Verify signature and print the certificate fingerprint** shows a `SHA256:` line.
   It must match your upload key's fingerprint from step 1.
5. In Play Console, create a release on a testing track (internal or closed testing) and upload `app-release.aab`.
   On the first upload, Play Console asks you to accept Play App Signing. Accept it.

### Before promoting to production

Install the internal-testing build on a real phone and check what the automated tests can't cover:

- Create a vault, lock and unlock it, and turn on fingerprint or face unlock in Settings.
- Add a photo and a PDF to the vault, then open and share them.
- Encrypt a file from the Files app and open it again. Try one at the **High** level.
- Share a file *to* Fortress from another app, and open a `.fortress` email attachment.
- Encrypt a message, paste it into a chat app, and decrypt it again.

New personal developer accounts must run a **closed test with at least 12 testers for 14 days** before Play allows a production release.
Google says this applies to personal accounts created after 13 November 2023; check what your Play Console dashboard asks for.

---

## Building locally

Requirements: JDK 21 and the Android SDK with `platforms;android-37.2`.

```sh
cd fortress-crypt-suite/android
./gradlew :core:test              # crypto core tests
./gradlew :app:testDebugUnitTest  # end-to-end UI test (Robolectric)
./gradlew :app:assembleDebug      # debug APK in app/build/outputs/apk/debug/
```

To run the Python cross-compatibility tests too, install the reference implementation (`pip install -e ../core-python "pqcrypto>=0.4,<1"`) and set `FORTRESS_PYTHON` to that Python before `:core:test`.

A local signed build reads the same values from environment variables: `FORTRESS_UPLOAD_KEYSTORE` (path to the `.jks`), `FORTRESS_UPLOAD_STORE_PASSWORD`, `FORTRESS_UPLOAD_KEY_ALIAS` and `FORTRESS_UPLOAD_KEY_PASSWORD`.
Without them, `bundleRelease` produces an unsigned bundle.

---

## If the upload key is lost or leaked

Because Google holds the app signing key, a lost or exposed upload key is recoverable.
Request an **upload key reset** from the app signing section of Play Console (under App integrity), create a new key as in step 1, and replace the four secrets.
If the key may have leaked, also delete the old secrets right away.
