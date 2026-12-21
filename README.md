# vault88scan
NIST SP 800-88 aligned pre/post drive assessment and Certificate of Destruction generator.

## What it does
- Captures drive identification, SMART health, and a pre-wipe data fingerprint (SHA-256)
- Works alongside `nwipe` to verify sanitization and log the result
- Generates JSON, Markdown, and PDF Certificates of Destruction

## Files
- `vault88scan.py` — main assessment and certificate generator
- `DriveWipe.sh` — example pipeline wrapper (pre -> nwipe -> post -> cert)
- `LICENSE` — MIT

## Usage
```bash
sudo python3 vault88scan.py pre /dev/sdX
sudo nwipe --logfile ~/vault88_reports/nwipe_sdX.log /dev/sdX
sudo python3 vault88scan.py post /dev/sdX
sudo python3 vault88scan.py --cert /dev/sdX --nwipe-log ~/vault88_reports/nwipe_sdX.log --operator "Your Name" --client "Client" --pdf
