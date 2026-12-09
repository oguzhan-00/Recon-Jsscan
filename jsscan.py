#!/usr/bin/env python
import os
import json
import urllib.request as urllib
import sys
import re

ENDPOINT = re.compile(
    r"""["'`]((?:https?://|wss?://)[^"'`\s<>]+|/[A-Za-z0-9_\-][^"'`\s<>]*)["'`]"""
)

SECRETS = {
    "AWS Access Key": r"\bAKIA[0-9A-Z]{16}\b",
    "Google API Key": r"\bAIza[0-9A-Za-z_\-]{35}",
    "GitHub Token": r"\bgh[pousr]_[A-Za-z0-9]{36}\b",
    "GitHub Fine-grained Token": r"\bgithub_pat_[A-Za-z0-9_]{82}",
    "GitLab Token": r"\bglpat-[A-Za-z0-9_\-]{20,}",
    "Atlassian/Jira Token": r"\bATATT3[A-Za-z0-9_\-=]{20,}",
    "Stripe Live Key": r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,}",
    "SendGrid Key": r"\bSG\.[\w\-]{22}\.[\w\-]{43}",
    "npm Token": r"\bnpm_[A-Za-z0-9]{36}\b",
    "Slack Webhook": r"https://hooks\.slack\.com/services/T\w+/B\w+/\w+",
    "GitLab Runner Token": r"\b(?:glrt-[A-Za-z0-9_\-.]{20,}|GR1348941[A-Za-z0-9_\-]{20,})",
    "Anthropic API Key": r"\bsk-ant-[A-Za-z0-9_\-]{20,}",
    "OpenAI API Key": r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9]{32,})",
    "xAI (Grok) API Key": r"\bxai-[A-Za-z0-9]{40,}",
    "Grok API Key": r"\bgsk_[A-Za-z0-9]{40,}",
    "Slack Token": r"\bxox[abprs]-[A-Za-z0-9\-]{10,}",
    "JWT": r"\beyJ[\w\-]+\.eyJ[\w\-]+\.[\w\-]+",
    "Private Key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "Generic Secret": r"""(?i)(?:api_?key|secret|token|passw(?:or)?d)["']?\s*[:=]\s*["']([^"'\s]{8,})["']""",
}

def load(source):
    if source.startswith(("http://", "https://")):
        req = urllib.Request(source, headers={"User-Agent": "jsscan/1.0"})
        with urllib.urlopen(req, timeout=10) as response:
            return response.read().decode("utf-8", errors="replace")
    if not os.path.isfile(source):
        raise ValueError(
            "Alert: File not found, check the file path. "
            "If it is an internet address, it must begin with http:// or https://"
        )
    with open(source, encoding="utf-8", errors="replace") as file:
        return file.read()

def scan(text):
    endpoints = sorted(set(ENDPOINT.findall(text)))
    secrets = set()
    for name, pattern in SECRETS.items():
        for x in re.finditer(pattern, text):
            value = x.group(1) if x.groups() else x.group(0)
            secrets.add((name, value))
    return {"endpoints": endpoints, "secrets": sorted(secrets)}

HELP = """Usage: python3 jsscan.py source [https://... or C:/User/...]

  source             JS URL or file path
  -l, --list FILE    A file where each line is a source
  --json             JSON output
  -h, --help         Show this help screen"""

def prompt(words):
  #kullanıcıdan girdileri al
    sources = []
    list_file = None
    as_json = False
    i = 0
    while i < len(words):
        word = words[i]
        if word in ("-h", "--help"):
            print(HELP)
            sys.exit(0)
        elif word == "--json":
            as_json = True
        elif word in ("-l", "--list"):
            if i + 1 >= len(words):
                sys.exit("Error: -l followed by no filename")
            list_file = words[i + 1]
            i += 1
        elif word.startswith("-"):
            sys.exit("Error: unknown option " + word)
        else:
            sources.append(word)
        i += 1
    return sources, list_file, as_json

def main():
    sources, list_file, as_json = prompt(sys.argv[1:])
    if list_file:
      if os.path.isfile(list_file):
          with open(list_file, encoding="utf-8") as f:
            sources += [line.strip() for line in f if line.strip()]
      else:
            sys.exit("Error: File not found: " + list_file)
    if not sources:
        sys.exit("Error: Provide at least one resource (help with -h)")
    results = {}
    for source in sources:
        try:
            results[source] = scan(load(source))
        except (OSError, ValueError) as e:
            print(f"[!] {source}: {e}", file=sys.stderr)

    if as_json:
        all_secrets = set()
        for r in results.values():
            all_secrets.update(r["secrets"])
        results["_summary"] = {"total_secrets": len(all_secrets)}
        print(json.dumps(results, indent=2))
        return
    all_secrets = set()
    for source, r in results.items():
        print(f"\n== {source}")
        for endpoint in r["endpoints"]:
            print(f"  [endpoint] {endpoint}")
        for name, value in r["secrets"]:
            print(f"  [secret]  {name}: {value}")
        all_secrets.update(r["secrets"])
    print(f"\n[+] Toplam secret: {len(all_secrets)}")

if __name__ == "__main__":
    main()
# bilgilerin nerden geldiğini yazma
# rastgele anahtarları tespit etme
# sonuc.txt dosyasına yazdırma
# html sayfasından js dosyalarını bulup devam etme 
# endpoint kapsamını genişlet(api/v2/lists/pass gibi)
