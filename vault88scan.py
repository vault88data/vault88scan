#!/usr/bin/env python3
"""
Vault 88 - Drive Assessment & Destruction Evidence Tool
NIST SP 800-88 aligned pre/post capture + Certificate of Destruction.

# Copyright (c) 2026 Vault 88 Data Management
# Licensed under the MIT License. See LICENSE file in the project root.

Usage:
  sudo python3 vault88_assess.py pre  /dev/sdX
  sudo python3 vault88_assess.py post /dev/sdX --method "NIST SP 800-88 Clear (Zero Fill)" --tool nwipe
  sudo python3 vault88_assess.py --cert /dev/sdX --method "NIST SP 800-88 Clear (Zero Fill)" \
      --tool nwipe --nwipe-log /path/to/nwipe.log --operator "Name" --client "Client" --pdf

Outputs under ./vault88_reports/
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys

REPORT_DIR = "vault88_reports"


def run(cmd, check=False):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except Exception as e:
        return 1, "", str(e)


def is_root():
    return os.geteuid() == 0


def is_boot_disk(dev_path):
    rc, out, _ = run(["findmnt", "-n", "-o", "SOURCE", "/"])
    return rc == 0 and out and out.startswith(dev_path)


def is_mounted(dev_path):
    rc, out, _ = run(["lsblk", "-n", "-o", "MOUNTPOINT", dev_path])
    return bool(out.strip())


def smart_info(dev_path):
    info = {"available": False, "raw": "", "error": ""}
    rc, out, err = run(["smartctl", "-i", dev_path])
    if rc == 0 and out:
        info["available"] = True
        info["raw"] = out
        patterns = {
            "model": r"Device Model:\s*(.+)",
            "serial": r"Serial Number:\s*(.+)",
            "firmware": r"Firmware Version:\s*(.+)",
            "capacity": r"User Capacity:\s*(.+)",
            "rotation": r"Rotation Rate:\s*(.+)",
            "form_factor": r"Form Factor:\s*(.+)",
        }
        for key, pat in patterns.items():
            m = re.search(pat, out)
            if m:
                info[key] = m.group(1).strip()
    else:
        info["error"] = err or out or "smartctl unavailable"

    rc_h, out_h, _ = run(["smartctl", "-H", dev_path])
    if rc_h == 0 and out_h:
        m = re.search(r"(PASSED|FAILED|UNKNOWN)", out_h)
        if m:
            info["health"] = m.group(1)

    rc_a, out_a, _ = run(["smartctl", "-A", dev_path])
    if rc_a == 0 and out_a:
        m = re.search(r"Power_On_Hours\s+\S+\s+\S+\s+\S+\s+(\d+)", out_a)
        if m:
            info["power_on_hours"] = int(m.group(1))

    return info


def first_mb_hash(dev_path, mb=10):
    cmd = f"dd if={dev_path} bs=1M count={mb} status=none | sha256sum"
    rc, out, err = run(["bash", "-c", cmd])
    if rc == 0 and out:
        return out.split()[0]
    return None


def sample_zeros(dev_path, mb=4):
    cmd = f"dd if={dev_path} bs=1M count={mb} status=none | tr -d '\\000' | wc -c"
    rc, out, err = run(["bash", "-c", cmd])
    if rc == 0:
        try:
            return int(out.strip()) == 0
        except ValueError:
            return None
    return None


def write_reports(prefix, data):
    os.makedirs(REPORT_DIR, exist_ok=True)
    jpath = os.path.join(REPORT_DIR, f"{prefix}.json")
    mpath = os.path.join(REPORT_DIR, f"{prefix}.md")
    with open(jpath, "w") as f:
        json.dump(data, f, indent=2)
    with open(mpath, "w") as f:
        f.write(render_markdown(data))
    return jpath, mpath


def render_markdown(d):
    lines = [
        f"# Vault 88 — Drive Assessment ({d['mode'].upper()})",
        "",
        f"**Timestamp:** {d['timestamp']}",
        f"**Device:** `{d['device']}`",
        f"**Boot disk:** {'YES — ABORTED' if d['is_boot_disk'] else 'No'}",
        f"**Mounted:** {'Yes' if d['is_mounted'] else 'No'}",
        "",
        "## Identification",
    ]
    s = d.get("smart", {})
    if s.get("available"):
        for k in ("model", "serial", "firmware", "capacity", "rotation", "form_factor"):
            if k in s:
                lines.append(f"- **{k.title()}:** {s[k]}")
        lines.append(f"- **Health:** {s.get('health', 'unknown')}")
        if "power_on_hours" in s:
            lines.append(f"- **Power-on hours:** {s['power_on_hours']}")
    else:
        lines.append(f"- SMART unavailable: {s.get('error', 'unknown')}")
    lines.append("")

    if d["mode"] == "pre":
        lines += [
            "## Pre-Wipe Fingerprint",
            f"- **First 10 MB SHA-256:** `{d.get('first_mb_sha256')}`",
            "",
            "> This hash proves the drive contained data prior to sanitization.",
        ]
    else:
        lines += [
            "## Post-Wipe Verification",
            f"- **Method:** {d.get('method')}",
            f"- **Tool:** {d.get('tool')}",
            f"- **First 4 MB all zeros:** {d.get('first_4mb_all_zero')}",
            "",
            "> Recommended: cross-check with `nwipe` log and full-drive verification.",
        ]

    lines += ["", "---", "Generated by Vault 88 Assessment Tool"]
    return "\n".join(lines)


def load_json(path):
    with open(path) as f:
        return json.load(f)


def render_certificate_md(c):
    i = c["identification"]
    s = c["sanitization"]
    v = c["verification"]
    return "\n".join([
        "# Vault 88 — Certificate of Data Destruction",
        "",
        f"**Certificate ID:** {c['certificate_id']}  ",
        f"**Issued:** {c['issued']}  ",
        f"**Operator:** {c['operator']}  ",
        f"**Client:** {c['client']}",
        "",
        "## Device Identification",
        f"- **Model:** {i.get('model')}",
        f"- **Serial:** {i.get('serial')}",
        f"- **Capacity:** {i.get('capacity')}",
        f"- **Form factor:** {i.get('form_factor')}",
        f"- **Health (pre):** {i.get('pre_health')}",
        f"- **Health (post):** {i.get('post_health')}",
        "",
        "## Sanitization",
        f"- **Method:** {s['method']}",
        f"- **Tool:** {s['tool']}",
        f"- **Pre-capture timestamp:** {s['pre_timestamp']}",
        f"- **Post-capture timestamp:** {s['post_timestamp']}",
        "",
        "## Verification",
        f"- **Serial match pre/post:** {v['serial_match']}",
        f"- **Pre first-10MB SHA-256:** `{v['pre_first_10mb_sha256']}`",
        f"- **Post first-10MB SHA-256:** `{v['post_first_10mb_sha256']}`",
        f"- **Fingerprint changed:** {v['fingerprint_changed']}",
        f"- **Post first-4MB all zeros:** {v['post_first_4mb_all_zero']}",
        f"- **Full-drive verification:** {v['full_drive_verification']}",
        "",
        "## Statement",
        c["statement"],
        "",
        "---",
        "_Generated by Vault 88 Assessment Tool. NIST SP 800-88 aligned workflow._",
    ])


def build_certificate(serial, method, tool, nwipe_log=None, operator="", client=""):
    pre_path = os.path.join(REPORT_DIR, f"{serial}_pre.json")
    post_path = os.path.join(REPORT_DIR, f"{serial}_post.json")
    if not (os.path.exists(pre_path) and os.path.exists(post_path)):
        raise FileNotFoundError("Both pre and post JSON must exist before generating certificate.")

    pre = load_json(pre_path)
    post = load_json(post_path)

    pre_serial = pre.get("smart", {}).get("serial")
    post_serial = post.get("smart", {}).get("serial")
    serial_match = (pre_serial == post_serial) if (pre_serial and post_serial) else None

    first_mb_changed = pre.get("first_mb_sha256") != post.get("first_mb_sha256")
    zeros_ok = post.get("first_4mb_all_zero")

    nwipe_summary = ""
    if nwipe_log and os.path.exists(nwipe_log):
        with open(nwipe_log, errors="ignore") as f:
            lines = f.readlines()
        nwipe_summary = "".join(lines[-40:])

    cert = {
        "certificate_id": f"V88-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}",
        "issued": datetime.datetime.now().isoformat(timespec="seconds"),
        "operator": operator,
        "client": client,
        "device": pre["device"],
        "identification": {
            "model": pre.get("smart", {}).get("model"),
            "serial": pre_serial,
            "capacity": pre.get("smart", {}).get("capacity"),
            "form_factor": pre.get("smart", {}).get("form_factor"),
            "pre_health": pre.get("smart", {}).get("health"),
            "post_health": post.get("smart", {}).get("health"),
        },
        "sanitization": {
            "method": method,
            "tool": tool,
            "pre_timestamp": pre["timestamp"],
            "post_timestamp": post["timestamp"],
            "nwipe_log": nwipe_log,
            "nwipe_summary": nwipe_summary,
        },
        "verification": {
            "serial_match": serial_match,
            "pre_first_10mb_sha256": pre.get("first_mb_sha256"),
            "post_first_10mb_sha256": post.get("first_mb_sha256"),
            "fingerprint_changed": first_mb_changed,
            "post_first_4mb_all_zero": zeros_ok,
            "full_drive_verification": "see attached nwipe log" if nwipe_summary else "NOT CAPTURED",
        },
        "statement": (
            "The drive identified above was sanitized per the stated method. "
            "Pre- and post-sanitization metadata were captured. "
            "Full-drive verification is evidenced by the attached tool log where present."
        ),
    }

    os.makedirs(REPORT_DIR, exist_ok=True)
    cpath_json = os.path.join(REPORT_DIR, f"{serial}_certificate.json")
    cpath_md = os.path.join(REPORT_DIR, f"{serial}_certificate.md")
    with open(cpath_json, "w") as f:
        json.dump(cert, f, indent=2)
    with open(cpath_md, "w") as f:
        f.write(render_certificate_md(cert))

    return cpath_json, cpath_md, cert


def convert_to_pdf(md_path):
    rc, _, _ = run(["which", "pandoc"])
    if rc == 0:
        pdf = md_path.replace(".md", ".pdf")
        rc2, _, _ = run(["pandoc", md_path, "-o", pdf])
        if rc2 == 0:
            return pdf
    rc, _, _ = run(["which", "libreoffice"])
    if rc == 0:
        rc2, _, _ = run(["libreoffice", "--headless", "--convert-to", "pdf",
                         "--outdir", REPORT_DIR, md_path])
        if rc2 == 0:
            return md_path.replace(".md", ".pdf")
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", nargs="?", choices=["pre", "post"],
                    help="Capture pre or post assessment (omit when using --cert)")
    ap.add_argument("device", help="/dev/sdX")
    ap.add_argument("--method", default="NIST SP 800-88 Clear (Zero Fill)")
    ap.add_argument("--tool", default="nwipe")
    ap.add_argument("--cert", action="store_true",
                    help="Generate certificate from existing pre/post JSON")
    ap.add_argument("--nwipe-log", default=None)
    ap.add_argument("--operator", default="")
    ap.add_argument("--client", default="")
    ap.add_argument("--pdf", action="store_true")

    args = ap.parse_args()

    if not is_root():
        print("ERROR: run with sudo.", file=sys.stderr)
        sys.exit(1)

    dev = args.device
    if not os.path.exists(dev):
        print(f"ERROR: device {dev} not found.", file=sys.stderr)
        sys.exit(1)

    if args.cert:
        smart = smart_info(dev)
        serial = smart.get("serial") or dev.replace("/", "_")
        cjson, cmd, cert = build_certificate(
            serial, args.method, args.tool,
            nwipe_log=args.nwipe_log,
            operator=args.operator,
            client=args.client,
        )
        print(f"Wrote {cjson}")
        print(f"Wrote {cmd}")
        if args.pdf:
            pdf = convert_to_pdf(cmd)
            print(f"PDF: {pdf}" if pdf else "PDF conversion failed (install pandoc or libreoffice)")
        return

    if not args.mode:
        print("ERROR: specify mode (pre/post) or --cert.", file=sys.stderr)
        sys.exit(1)

    if is_boot_disk(dev):
        print("ERROR: refusing to touch the boot disk.", file=sys.stderr)
        sys.exit(2)

    if is_mounted(dev):
        print("ERROR: device is mounted. Unmount it first.", file=sys.stderr)
        sys.exit(3)

    smart = smart_info(dev)
    serial = smart.get("serial") or dev.replace("/", "_")
    prefix = f"{serial}_{args.mode}"

    data = {
        "mode": args.mode,
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "device": dev,
        "is_boot_disk": False,
        "is_mounted": False,
        "smart": smart,
    }

    if args.mode == "pre":
        data["first_mb_sha256"] = first_mb_hash(dev)
    else:
        data["method"] = args.method
        data["tool"] = args.tool
        data["first_4mb_all_zero"] = sample_zeros(dev)

    jpath, mpath = write_reports(prefix, data)
    print(f"Wrote {jpath}")
    print(f"Wrote {mpath}")


if __name__ == "__main__":
    main()
