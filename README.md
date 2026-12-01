# IDM2MDM Bridge

A lightweight Windows ARM64 localhost bridge for legacy IDM browser userscripts. It accepts IDM-style HTTP requests on `127.0.0.1:1001` and forwards supported download metadata to the running Mister Download Manager (MDM) 0.5.2+ instance through MDM's authenticated local IPC channel.

## Current status

This is an early implementation, not a finished compatibility layer. The initial receiver handles POST requests under `/client/*`, parses length-prefixed `MSG#` fields, and forwards URL, filename, referer, origin, cookie, user-agent and size where present. Unsupported IDM message types and arbitrary request headers are not yet fully translated. The exact IDM response protocol still needs validation against multiple real userscripts.

## Build

GitHub Actions builds on the native `windows-11-arm` runner. The workflow tests the code, compiles for `aarch64-pc-windows-msvc`, checks the PE machine type is ARM64, and uploads the EXE as an Actions artifact.

## Runtime requirements

- Windows ARM64.
- Mister Download Manager 0.5.2 or later, running in the same Windows user session.
- The bridge binds only to IPv4 loopback at `127.0.0.1:1001`; it is not intended to be exposed to a LAN.
- On first launch, the bridge registers itself in the current user's Windows Run key and starts quietly in the background. Run `idm2mdm-bridge.exe --uninstall-startup` to remove that startup entry.
- Runtime diagnostics are written to `%LOCALAPPDATA%\\IDM2MDM-Bridge\\bridge.log`.
- If another program (including IDM) already owns port 1001, the bridge cannot start until that listener is stopped or the port is changed in both the bridge and scripts.

## Security

The bridge only accepts loopback connections and forwards through MDM's own token-protected IPC endpoint. Do not change the listener to `0.0.0.0`. Browser-origin/CORS headers are provided for userscript requests; they are not an authentication mechanism.

## Planned work

- Validate IDM response framing and request field mappings against the user's LinkSwift and cloud-drive scripts.
- Add support for common IDM request variants and queue/path flags.
- Add one-time startup configuration and a quiet background mode.
- Add diagnostics and end-to-end tests using an actual MDM instance.
