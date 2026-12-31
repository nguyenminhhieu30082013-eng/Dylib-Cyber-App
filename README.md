# Cyber Dylib

Standalone iOS arm64 authentication dylib. This repository builds `CyberAuth.dylib` only; it does not build or package an IPA.

## Authentication flow

- Uses the SASUKE Auth Dylib launch-gate pattern: constructor bootstrap, delayed retries, foreground/scene lifecycle callbacks, and a dedicated high-level `UIWindow` that covers the host app.
- The Cyber-branded native key screen is shown until the KEY is accepted by Cyber - Sever.
- Saved KEY is stored in Keychain and revalidated with Cyber - Sever whenever the gate is presented after launch/foreground activation.
- Server-provided expiry is normalized from Unix seconds or milliseconds, cached locally, and schedules a blocking gate when the expiry time is reached. A permanent KEY is represented by `expires_at: 0`.
- Invalid, expired, revoked, or unverifiable KEY leaves the gate visible; failed verification never dismisses the overlay.

## Cyber - Sever API

- `POST https://cyber---sever.hk5ypn8wvy-437.workers.dev/api/verify`
- JSON request: `{ "key": "CYBER-..." }`
- Expected JSON success: `{ "ok": true, "message": "...", "expires_at": 0 }` for a permanent KEY, or a future Unix timestamp for a time-limited KEY.

## Build

GitHub Actions workflow: `.github/workflows/build-dylib.yml`.

- Output artifact: `Cyber-Dylib-build`
- Binary: `CyberAuth.dylib`
- Target: iOS arm64
- No IPA build step is present.

Compilation success confirms the dylib artifact was produced; runtime injection and behavior must still be verified in the target app with ESign.