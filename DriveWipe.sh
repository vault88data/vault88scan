#!/bin/bash

DRIVE="/dev/sdb"
LOG="~/Desktop/vault88_reports/nwipe_$(basename $DRIVE).log"
OPERATOR="Your Name"
CLIENT="Client Name"

echo "⚠️  VAULT 88 DRIVE WIPE PIPELINE ⚠️"
echo "Target drive: $DRIVE"
read -p "Have you verified the drive path and updated the script for this drive? (y/n): " confirm
if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
    echo "Aborted."
    exit 1
fi

sudo python3 vault88scan.py pre "$DRIVE"
mkdir -p "$(dirname "$LOG")"
sudo nwipe --logfile "$LOG" "$DRIVE"
sudo python3 vault88scan.py post "$DRIVE"
sudo python3 vault88scan.py --cert "$DRIVE" --nwipe-log "$LOG" --operator "$OPERATOR" --client "$CLIENT" --pdf
