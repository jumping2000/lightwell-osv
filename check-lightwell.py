from datetime import datetime
import json
import os
import urllib.request

INPUT_FILE = "librerie.txt"
OUTPUT_FILE = "report.md"
OSV_API_URL = "https://osv.dev"


def parse_input_line(line):
  parts = line.split(":")
  if len(parts) == 2:
    return f"{parts[0]}:{parts[1]}", None
  elif len(parts) >= 3:
    return f"{parts[0]}:{parts[1]}", parts[2]
  return None, None


def load_packages(file_path):
  if not os.path.exists(file_path):
    print(f"[!] File '{file_path}' non trovato.")
    return []

  items = []
  with open(file_path, "r", encoding="utf-8") as f:
    for line in f:
      clean_line = line.strip()
      if clean_line and not clean_line.startswith("#"):
        pkg_name, version = parse_input_line(clean_line)
        if pkg_name:
          items.append((pkg_name, version))
  return items


def check_lightwell_patches(package_name, version=None):
  payload = {
      "package": {"name": package_name, "ecosystem": "Red Hat Lightwell"}
  }
  if version:
    payload["version"] = version

  req = urllib.request.Request(
      OSV_API_URL,
      data=json.dumps(payload).encode("utf-8"),
      headers={"Content-Type": "application/json"},
      method="POST",
  )

  try:
    with urllib.request.urlopen(req) as response:
      data = json.loads(response.read().decode("utf-8"))
      vulns = data.get("vulns", [])

      if not vulns:
        return "Nessuna patch/advisory trovato", "-", "-"

      fixed_versions = set()
      cves = set()

      for v in vulns:
        cves.update(v.get("aliases", []))
        if not v.get("aliases"):
          cves.add(v.get("id", ""))

        for affected in v.get("affected", []):
          if affected.get("package", {}).get("name") == package_name:
            for r in affected.get("ranges", []):
              for event in r.get("events", []):
                if "fixed" in event:
                  fixed_versions.add(event["fixed"])

      status = "✅ Patch disponibile" if fixed_versions else "⚠️ Solo advisory"
      cves_str = ", ".join(sorted(cves)) if cves else "-"
      fixed_str = (
          ", ".join(f"`{v}`" for v in sorted(fixed_versions))
          if fixed_versions
          else "-"
      )

      return status, fixed_str, cves_str

  except Exception as e:
    return f"❌ Errore: {e}", "-", "-"


def generate_markdown_report(results):
  now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
  lines = [
      "# Report Patch Red Hat Lightwell (OSV.dev)",
      f"*Ultimo aggiornamento: {now}*\n",
      (
          "| Libreria | Versione cercata | Stato | Versioni Patchate"
          " (`.rhlw`) | CVE / Advisory |"
      ),
      "| :--- | :--- | :--- | :--- | :--- |",
  ]

  for pkg, ver, status, fixed, cves in results:
    ver_display = f"`{ver}`" if ver else "*Tutte*"
    lines.append(f"| `{pkg}` | {ver_display} | {status} | {fixed} | {cves} |")

  with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
  print(f"[OK] Report salvato in '{OUTPUT_FILE}'.")


if __name__ == "__main__":
  packages_to_check = load_packages(INPUT_FILE)
  results = []

  for pkg, ver in packages_to_check:
    print(f"Controllo {pkg} ({ver if ver else 'generica'})...")
    status, fixed, cves = check_lightwell_patches(pkg, ver)
    results.append((pkg, ver, status, fixed, cves))

  generate_markdown_report(results)
