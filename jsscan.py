#!/usr/bin/env python
import os
import sys
import re
import json
import math
import urllib.request

ENDPOINT = re.compile(
    r"""["'`]((?:https?://|wss?://)[^"'`\s<>]+|/[A-Za-z0-9_\-][^"'`\s<>]*)["'`]"""
)

RANDOM_CANDIDATE = re.compile(r"""["'`]([A-Za-z0-9_\-+=]{20,100})["'`]""")

ENTROPY_THRESHOLD = 4.2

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

# kaynağı oku
def load(source):

    if source.startswith("http://") or source.startswith("https://"):
        request = urllib.request.Request(source, headers={"User-Agent": "jsscan/1.0"})
        response = urllib.request.urlopen(request, timeout=10)
        content = response.read().decode("utf-8", errors="replace")
        return content

    if not os.path.isfile(source):
        raise ValueError(
            "Alert: File not found, check the file path. "
            "If it is an internet address, it must begin with http:// or https://"
        )

    file = open(source, encoding="utf-8", errors="replace")
    content = file.read()
    file.close()
    return content

def location(text, pos):
    line = text.count("\n", 0, pos) + 1               # öncesindeki \n sayısı + 1
    previous_line_end = text.rfind("\n", 0, pos)       
    column = pos - previous_line_end                   # satır başından uzaklık
    return str(line) + ":" + str(column)


def entropy(s):
    if len(s) == 0:
        return 0.0

    counter = {}
    for char in s:
        if char in counter:
            counter[char] = counter[char] + 1
        else:
            counter[char] = 1

    total = 0.0
    for count in counter.values():
        p = count / len(s)
        total = total - p * math.log2(p)
    return total


def looks_random(value):
    has_digit = re.search(r"[0-9]", value) is not None
    has_letter = re.search(r"[A-Za-z]", value) is not None
    if not (has_digit and has_letter):
        return False

    if entropy(value) >= ENTROPY_THRESHOLD:
        return True
    return False


def add_found(found, key, position):
    if key in found:
        found[key].append(position)
    else:
        found[key] = [position]

# ---------------------------------------------------------------------

def scan(text):
    # --- Endpointleri bul ---
    endpoints_found = {}   
    for match in ENDPOINT.finditer(text):
        address = match.group(1)
        position = location(text, match.start(1))
        add_found(endpoints_found, address, position)

    # --- Bilinen secret türlerini bul ---
    secrets_found = {}     
    for name, pattern in SECRETS.items():
        for match in re.finditer(pattern, text):
            if match.groups():
                group_no = 1
            else:
                group_no = 0
            value = match.group(group_no)
            position = location(text, match.start(group_no))
            add_found(secrets_found, (name, value), position)

    known_values = []
    for (name, value) in secrets_found.keys():
        known_values.append(value)

    for match in RANDOM_CANDIDATE.finditer(text):
        value = match.group(1)

        # Zaten bilinen bir secret ise atla
        already_exists = False
        for known in known_values:
            if value in known or known in value:
                already_exists = True
                break
        if already_exists:
            continue

        # Random ise listeye ekle
        if looks_random(value):
            position = location(text, match.start(1))
            add_found(secrets_found, ("High Entropy String", value), position)

    # -- Listeyi oluştur ---
    endpoint_list = []
    for address in sorted(endpoints_found.keys()):
        endpoint_list.append({
            "value": address,
            "locations": endpoints_found[address],
        })

    secret_list = []
    for key in sorted(secrets_found.keys()):
        secret_type = key[0]
        value = key[1]
        secret_list.append({
            "type": secret_type,
            "value": value,
            "locations": secrets_found[key],
        })

    return {"endpoints": endpoint_list, "secrets": secret_list}

HELP = """Usage: python3 jsscan.py source [https://... or C:/User/...]

  source             JS URL or file path
  -l, --list FILE    A file where each line is a source
  -o, --output FILE  Output file (default: sonuc.txt)
  --json             JSON output
  -h, --help         Show this help screen"""


def prompt(words):
    # Girdiyi oku
    sources = []
    list_file = None
    output = "sonuc.txt"    # varsayılan çıktı dosyası
    as_json = False

    i = 0
    while i < len(words):
        word = words[i]

        if word == "-h" or word == "--help":
            print(HELP)
            sys.exit(0)

        elif word == "--json":
            as_json = True

        elif word == "-l" or word == "--list":
            if i + 1 >= len(words):
                sys.exit("Error: -l followed by no filename")
            list_file = words[i + 1]
            i = i + 1        # dosya isimlerini atla

        elif word == "-o" or word == "--output":
            if i + 1 >= len(words):
                sys.exit("Error: -o followed by no filename")
            output = words[i + 1]
            i = i + 1          

        elif word.startswith("-"):
            sys.exit("Error: unknown option " + word)

        else:
            sources.append(word)   # tire ile başlamıyorsa kaynak ismidir

        i = i + 1

    return sources, list_file, as_json, output

def fmt_locs(locs):
    # Konum listesini yazıya çevirir
    limit = 5
    text_output = ", ".join(locs[:limit])
    if len(locs) > limit:
        text_output = text_output + " (+" + str(len(locs) - limit) + ")"
    return text_output


def render_text(results):
    lines = []
    all_secrets = set()   # aynı secretı iki kez saymamak için

    for source, result in results.items():
        lines.append("")
        lines.append("== " + source)

        for e in result["endpoints"]:
            lines.append("  [endpoint] " + e["value"] + "  @ " + fmt_locs(e["locations"]))

        for s in result["secrets"]:
            lines.append(
                "  [secret]  " + s["type"] + ": " + s["value"] + "  @ " + fmt_locs(s["locations"])
            )
            all_secrets.add((s["type"], s["value"]))

    lines.append("")
    lines.append("[+] Total secrets: " + str(len(all_secrets)))
    return "\n".join(lines)

def main():
    sources, list_file, as_json, output = prompt(sys.argv[1:])


    if list_file:
        if not os.path.isfile(list_file):
            sys.exit("Error: File not found: " + list_file)
        f = open(list_file, encoding="utf-8")
        for line in f:
            line = line.strip()
            if line != "":
                sources.append(line)
        f.close()

    if len(sources) == 0:
        sys.exit("Error: Provide at least one resource (help with -h)")

    # Her kaynağı tara
    results = {}
    for source in sources:
        try:
            content = load(source)
            results[source] = scan(content)
        except (OSError, ValueError) as e:
            # Hata olursa uyar
            print("[!] " + source + ": " + str(e), file=sys.stderr)

    # Çıktıyı hazırla
    if as_json:
        all_secrets = set()
        for result in results.values():
            for s in result["secrets"]:
                all_secrets.add((s["type"], s["value"]))
        results["_summary"] = {"total_secrets": len(all_secrets)}
        out = json.dumps(results, indent=2, ensure_ascii=False)
    else:
        out = render_text(results)

    print(out)

    # Dosyaya yaz
    file = open(output, "w", encoding="utf-8")
    file.write(out + "\n")
    file.close()
    print("\n[+] Results written: " + output, file=sys.stderr)


if __name__ == "__main__":
    main()

# html sayfasından js dosyalarını bulup taramaya devam 
# Endpoint kapsamını genişlet (api/v2/lists/pass gibi)
