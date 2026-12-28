# Mnesic Mobile Equal-Citizen Nodes

Mnesic mobile builds package the zero-dependency TypeScript/JS core (`dist/`) inside thin native shells so Android, iOS, and HarmonyOS devices run as Tier-2 equal-citizen nodes (local encrypted bank, peer-to-peer sync via `mns-relay`, and on-demand Reverse MCP Tunnel) without Termux, `cloudflared`, or occupying the OS VPN slot.

## Shared Embedded Runtime Protocol (`nodejs-mobile` v18.20.4)

- `node:crypto` (`Ed25519`, `X25519`, `AES-256-GCM`) is built in and verified by `probeMobileRuntimeCompatibility()`.
- `RelayTunnelClient` uses a zero-dependency RFC 6455 client over `node:http` / `node:https` (`ZeroDepWsClient`), requiring no global `WebSocket`.
- `node:sqlite` (`DatabaseSync`) is absent in Node 18. Core storage (`StateStore`, `GlobalConfirmationNonceStore`) routes through `src/profile/local-offline/sqlite-adapter.ts`. Each native shell opens two anonymous OS pipe pairs: one for JSON-line control IPC (`createMobileIpcHandler`) and one for synchronous native SQLite (`registerSqliteDriver`).

## One-Step Asset Sync

From the repo root, compile TypeScript and sync `dist/src/` into all three mobile shells:

```bash
npm run bundle:mobile
```

## Platform Packaging Steps

1. **Android (`mobile/android/`)**: drop `nodejs-mobile` v18.20.4 prebuilt headers and `libnode.so` into `mobile/android/app/libs/nodejs-mobile/` (`include/node/` and `bin/<abi>/libnode.so`), then run `./gradlew assembleRelease` or build in Android Studio (JDK 17 + Android SDK 34 + NDK).
2. **iOS (`mobile/ios/`)**: place `NodeMobile.xcframework` into `mobile/ios/Frameworks/`, run `xcodegen generate` inside `mobile/ios/`, and build `MnesicMobile.xcodeproj` in Xcode 15+ (iOS 16+ target, zero VPN entitlements).
3. **HarmonyOS (`mobile/harmonyos/`)**: open `mobile/harmonyos/` in DevEco Studio (HarmonyOS 5.0 / API 12), attach the native Node/NAPI module for `rawfile/nodejs-project/main.mjs`, and build the HAP.
