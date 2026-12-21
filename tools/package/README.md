# NoLag Windows packaging

## Build an internal test installer

On Windows x64 with the MSVC toolchain, WebView2, Rust, Node.js 20+, pnpm 9+ and PowerShell 5.1:

1. Obtain the official WinDivert 2.2.2-A binary ZIP and matching source ZIP. Do not restore a quarantined file or disable security software.
2. Run tools/package/Prepare-WinDivert.ps1 to verify and stage the official files.
3. Run:

    .\tools\package\Build-NoLagWindows.ps1 -WinDivertStagingDirectory .\windivert-staging

The build script compiles the Windows service, stages its binary and the verified driver/license/source files, and builds a per-machine NSIS installer. The installer registers NoLagNetworkService as LocalSystem and protects HKLM\SOFTWARE\NoLag for LocalSystem and Administrators. It stores InstallerUserSid for the named-pipe DACL. Uninstall stops and deletes the service and removes the protected session configuration.

The NSIS installer is **unsigned unless a publisher certificate is applied separately**. This output is an internal test package, not a trusted public release. SmartScreen or enterprise policy may warn or block it. The repository does not contain a NoLag publisher certificate.

## Real-game test prerequisites

The installer alone does not provide a relay or a signed session. Deploy the relay, configure only verified game UDP destination CIDRs/ports, issue a short-lived signed session with crates/nolag-provisioner, and import it with tools/provision/Import-NoLagProvision.ps1. See docs/SETUP.md.

This service build currently supports one local UDP bind; Always Multipath and multi-interface binding are refused. Physical Windows 10/11 capture/reinjection, failover, network restoration, anti-cheat compatibility and in-game latency acceptance remain mandatory. Do not use a primary competitive account during initial validation.
