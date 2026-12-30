# Driftwise: Paket des lokalen Agenten prüfen

*English version below.*

Mit diesem Skript prüfen Sie ein Paket des lokalen Agenten von Driftwise, **bevor** Sie es einrichten. Es kommt bewusst nicht vom
Driftwise-Server: So fällt ein manipuliertes Paket auch dann auf, wenn der Server selbst betroffen wäre.

1. In Driftwise unter **Tenant › Lokaler Agent** drei Dateien in denselben Ordner herunterladen: das Paket
   `driftwise-agent-<Version>.zip`, die Prüfsumme `….zip.sha256` und die Signatur `….zip.sha256.sig`.
2. `Test-M365AgentPackage.ps1` aus diesem Repository in denselben Ordner legen.
3. In PowerShell in diesem Ordner ausführen (Windows PowerShell 5.1 oder PowerShell 7, keine Administratorrechte nötig):

   ```powershell
   .\Test-M365AgentPackage.ps1 -Path .\driftwise-agent-<Version>.zip
   ```

Blockiert PowerShell das Skript, geben Sie es zuerst für dieses Fenster frei:
`Unblock-File .\Test-M365AgentPackage.ps1; Set-ExecutionPolicy -Scope Process RemoteSigned`

„Paket in Ordnung“: Sie können den Agenten einrichten. „NICHT EINRICHTEN“: Bitte das Paket nicht entpacken und an Ihren Ansprechpartner für
Driftwise wenden.

Fingerabdruck des Schlüssels, mit dem die Pakete signiert sind (auch in `FINGERPRINT`, Schlüssel in `driftwise-agent-key.pub`):

```text
SHA256:qTy8Zv0s/j7VzG+IokXEHs5WMP7no0xsfHH9BaiCACQ
```

Pakete bis Version 2.77.1 tragen diese Signatur noch nicht. Von ihnen nimmt das Skript nur die Versionen 2.75.0 bis 2.77.1 an und erkennt sie
an ihrem SHA-256.

## Driftwise: check the local agent package

This script checks a Driftwise local agent package **before** you set it up. It deliberately does not come from the Driftwise server, so a
tampered package is detected even if the server itself were affected.

1. In Driftwise under **Tenant › Local agent**, download three files to the same folder: the package `driftwise-agent-<version>.zip`, the
   checksum `….zip.sha256` and the signature `….zip.sha256.sig`.
2. Put `Test-M365AgentPackage.ps1` from this repository in the same folder.
3. Run it in PowerShell in that folder (Windows PowerShell 5.1 or PowerShell 7, no administrator rights needed):

   ```powershell
   .\Test-M365AgentPackage.ps1 -Path .\driftwise-agent-<version>.zip
   ```

If PowerShell blocks the script, allow it for this window first:
`Unblock-File .\Test-M365AgentPackage.ps1; Set-ExecutionPolicy -Scope Process RemoteSigned`

“Package is valid”: you can set up the agent. “DO NOT INSTALL”: please do not unpack the package and contact the person who looks after
Driftwise for you.

The fingerprint of the key that signs the packages is shown above and in `FINGERPRINT`; the key itself is in `driftwise-agent-key.pub`.
Packages up to version 2.77.1 do not carry this signature yet. Of these, the script accepts only versions 2.75.0 to 2.77.1 and identifies them
by their SHA-256.
