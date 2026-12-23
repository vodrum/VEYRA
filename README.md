# VEYRA

**Work in progress.** VEYRA is an unfinished, local Windows scanner and report reader for FiveM. This release runs without an account or a server.

## Scanner and Reader

**Scanner** runs one scan on the player's PC. Choose a language and start the scan. The progress bar tracks the current phase. When the scan finishes, select **Open report**.

**Reader** groups findings by priority. Expand a row to inspect the matched artifact, the rule and its source. Open the hardware view for device history or export the report for manual review.

This edition builds both interfaces into one local executable, `VEYRA.exe`. The original two-app design separates the player-facing Scanner from the staff-only Reader.

## System architecture

<p align="center">
  <a href="https://raw.githubusercontent.com/vodrum/VEYRA/main/screenshots/veyra-architecture-4k.png"><img src="screenshots/veyra-architecture-4k.png" alt="VEYRA architecture by vodrum, from staff invitation through Windows scanning and evidence matching to the proposed VPS and report review" width="560"></a>
</p>

<p align="center"><a href="https://raw.githubusercontent.com/vodrum/VEYRA/main/screenshots/veyra-architecture-4k.png">Open the full 4K map (2160 × 3840)</a></p>

## Interface gallery

| Current Scanner | Earlier Scanner |
| --- | --- |
| [![Current scanner running a demonstration scan](screenshots/clean-scanner.png)](screenshots/clean-scanner.png) | [![Earlier scanner with a sidebar](screenshots/legacy-scanner.png)](screenshots/legacy-scanner.png) |
| **Current Reader** | **Earlier Reader** |
| [![Current Reader with grouped findings](screenshots/clean-reader.png)](screenshots/clean-reader.png) | [![Earlier Reader with technical evidence](screenshots/legacy-reader.png)](screenshots/legacy-reader.png) |

Select an image for the full-size view. These previews use synthetic data. The earlier layouts are shown with simplified branding for comparison.

## FiveM rules and DLL analysis

The included YARA-X rules check for patterns associated with Eulen, Ghost, RedEngine, Skript, Susano, Macho and other FiveM cheat families. See [FiveM.yar](FiveM.yar) and [Extra.yar](Extra.yar) for the actual conditions.

For eligible DLLs, the scanner examines file contents with YARA-X and checks whole-file SHA-256 hashes against indicators. The same workflow covers supported EXE, ASI and SYS files. A matching string and an exact file hash are different kinds of evidence. The repository includes detection rules, not cheat DLLs or a complete database of every build.

## What VEYRA checks

| Area | Evidence |
| --- | --- |
| FiveM | File names, known hashes and YARA-X string patterns in supported files |
| Local storage | Eligible files on accessible local volumes and supported archive entries |
| Windows activity | Available event logs, registry records, Prefetch and process information |
| Drivers | Driver paths, file signatures and hashes listed in bundled public datasets |
| PCIe and DMA | Device identities, slot history, startup failures and changes recorded by Windows |
| FPGA | Recognized firmware file names and device identifiers in supported bitstream headers |
| Displays | Monitor records and differences between recorded display configurations |

A file match identifies an artifact. Execution evidence is listed separately. PCIe and display records describe what Windows observed. VEYRA does not capture raw DMA traffic or directly identify a transparent video fuser.

### DMA communication (experimental design)

Branch **05B** in the [4K architecture map](https://raw.githubusercontent.com/vodrum/VEYRA/main/screenshots/veyra-architecture-4k.png) outlines a proposed two-PC test. The public Scanner reads local Windows device records. It does not directly access a DMA device or contact a second PC.

1. **Device identification** — Identify candidate DMA devices using PCIe identifiers, drivers and slot history.
2. **PCIe event correlation** — Match device changes with timestamped Windows events.
3. **Second PC communication** — Test whether a candidate device can establish a link with an explicitly authorized second PC in a controlled environment.
4. **Cross-device analysis** — Compare timestamps from both PCs and flag discrepancies for manual review.

## Reader

- Review grouped findings in priority order and expand the supporting evidence.
- Search longer reports and inspect incomplete checks.
- Open the hardware view and review individual results.
- Export JSON or print to PDF locally.

## Run

Use Windows x64 with .NET Framework 4.8. Start **VEYRA.exe** and approve the Windows administrator prompt. Choose English, Italian, Spanish or French. Use the scanner on a computer you own or have permission to inspect.

Reports stay on the PC. Exported files contain technical details about the machine. Keep them out of public issues and pull requests.

## Build from source

1. Download the Windows x64 CLI from [YARA-X 1.25.0](https://github.com/VirusTotal/yara-x/releases/tag/v1.25.0).
2. Place `yr.exe` next to `build.ps1`. The script verifies its SHA-256 and the bundled detection datasets.
3. Run `./build.ps1` in PowerShell from the project directory. The output is `VEYRA.exe`.

## Backend design (offline in this release)

The client-side workflow is preserved in [Cloud.cs](Cloud.cs), [Reader.cs](Reader.cs) and [ReaderKey.cs](ReaderKey.cs). The network transport in [Api.cs](Api.cs) is disabled.

1. An authenticated operator creates a short-lived scan invitation tied to their organization. The invitation authorizes one upload.
2. The Scanner prepares the session and sends a versioned report over HTTPS. The service validates it and stores it under an internal UUID. Retrying the same upload returns the same receipt.
3. After storage, the Scanner displays a public lookup code such as `RNG-7K4M-P9X2-Q8TF-W3NC`. The service generates 16 random characters in four groups, checks uniqueness and retries on collision.
4. The operator enters the code in the Reader. The service checks the session, organization, role and expiry before returning the report. The code alone grants no access. Review notes stay separate from the original evidence.

Local reports use a separate `VEYRA-` identifier and stay on the PC. No server, credentials or deployment configuration are included.

### VPS deployment and encryption

The project includes the client-side groundwork for a self-hosted backend on a VPS. The Scanner prepares a versioned upload. The Reader includes RSA/SHA-256 request signing with a non-exportable Windows CNG key. Signatures authenticate requests when verified by the server. They do not encrypt report contents.

The intended deployment uses three layers:

- **In transit** - A reverse proxy terminates HTTPS with a trusted TLS certificate and automatic renewal. The API listens on a private interface.
- **At rest** - The backend encrypts stored reports and backups. Encryption keys stay on the server, separate from the database, client binaries and source repository.
- **Access control** - The API verifies signed Reader requests, enforces organization and role boundaries, limits lookup attempts and logs access. Expired reports are removed according to a retention policy.

This is the deployment design. The public build runs locally with the transport disabled. It does not provision a VPS, activate server-side encryption or encrypt local JSON and PDF exports.

## Project layout

- `Automatic.cs`, `DiskScan.cs`, `FiveM.cs` and the YARA files cover file selection and matching.
- `Signals.cs`, `SlotHistory.cs` and `Topology.cs` handle Windows and hardware observations.
- `Local.cs`, `Digest.cs` and `Reader.cs` assemble and display the report.

Third-party data sources and license notices are listed in `NOTICE.txt`, `FeedSources.txt` and the bundled license files.

## Ownership and commercial use

I created VEYRA and retain ownership of my original work. Third-party components and datasets remain the property of their respective owners.

If you plan to use VEYRA or any part of it in a product or service that generates revenue, I'd appreciate a private message before you launch. You can find me on [GitHub](https://github.com/vodrum).
