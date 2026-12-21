# Verified WinDivert staging

NoLag does not commit or auto-download kernel-driver files. The Windows service expects WinDivert.dll and WinDivert64.sys under its installed drivers directory.

Obtain both the official WinDivert 2.2.2-A binary ZIP and its corresponding source ZIP from the upstream project release. Run:

    .\tools\package\Prepare-WinDivert.ps1 -ArchivePath .\WinDivert-2.2.2-A.zip -SourceArchivePath .\WinDivert-2.2.2-Source.zip -OutputDirectory .\windivert-staging

The helper verifies the release archive hashes confirmed by the upstream project owner, exact x64 DLL and driver hashes, Authenticode validity and the reported driver signer thumbprint. It also stages the upstream licence text and source archive. It refuses any mismatch and does not change antivirus settings.

Important security notice: the upstream issue tracker records Microsoft Defender quarantining the official binary ZIP before extraction. The upstream project owner said it was submitted to Microsoft for review, but the retrieved issue has no artifact-specific clean verdict. Do not restore quarantined files, disable Defender or add exclusions. Stop if your protection software flags the release and use a reviewed replacement only after an artifact-level vendor determination.

The Windows service independently pins both binary hashes and verifies the kernel driver's Authenticode chain before loading WinDivert.dll. Staging is not installation, service registration, a signed NoLag installer or proof of real-game capture.
