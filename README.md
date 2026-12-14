# BetteRecovery

A fast, multi-threaded drop-in replacement for OpenCore's `macrecovery.py`.

## Why BetteRecovery?
Apple's recovery servers (`osrecovery.apple.com`) aggressively throttle single HTTP connections. Because the stock `macrecovery.py` downloads files sequentially on a single thread, downloads often crawl at ~150 KB/s regardless of your actual internet speed.

**BetteRecovery.py** solves this by splitting large downloads into parallel HTTP `Range` requests across 16 concurrent threads, saturating your full bandwidth with zero external dependencies.

## Features
- **16x Multi-Threaded Downloads:** Splits `.dmg` files into 2 MB chunks across 16 worker threads with automatic retries.
- **Zero Dependencies:** Uses only the Python 3 standard library (`urllib`, `concurrent.futures`, `threading`).
- **Drop-In Replacement:** Uses the exact same CLI flags, output directory (`com.apple.recovery.boot`), and file naming as `macrecovery.py`.
- **Full Integrity Verification:** Preserves Apple `AssetToken` session authentication and validates every chunk against Apple's signed `.chunklist` SHA-256 hashes.

## Usage
Requires **Python 3.6+**. Run it just like `macrecovery.py`:

    python3 BetteRecovery.py -b Mac-AF89B6D9451A490B -m 00000000000000000 -os latest download

*(On Windows, use `py BetteRecovery.py ...` or `python BetteRecovery.py ...`)*

### Common Board IDs

| macOS Version | Command |
| :--- | :--- |
| **Latest Supported** | `python3 BetteRecovery.py -b Mac-AF89B6D9451A490B -m 00000000000000000 -os latest download` |
| **macOS Sonoma (14)** | `python3 BetteRecovery.py -b Mac-827FAC58A8FDFA22 -m 00000000000000000 download` |
| **macOS Ventura (13)** | `python3 BetteRecovery.py -b Mac-B4834CEBD503ACC2 -m 00000000000000000 download` |
| **macOS Monterey (12)** | `python3 BetteRecovery.py -b Mac-FFE5EF870D7BA81A -m 00000000000000000 download` |
| **macOS Big Sur (11)** | `python3 BetteRecovery.py -b Mac-42FD25EABCABB274 -m 00000000000000000 download` |

For a full list of Board IDs and MLBs, see the [Dortania OpenCore Install Guide](https://dortania.github.io/OpenCore-Install-Guide/).

## Credits & License
- **Original Author:** [vit9696](https://github.com/vit9696) & [Acidanthera](https://github.com/acidanthera) (`macrecovery.py` from OpenCorePkg)
- **Multi-Threaded Modification:** Craig-Tucker

Licensed under the **BSD 3-Clause License** — see the `LICENSE` file for details.
