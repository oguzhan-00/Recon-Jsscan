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

# 2) KAYNAĞI OKU

def load(source):

    if source.startswith("http://") or source.startswith("https://"):
        istek = urllib.request.Request(source, headers={"User-Agent": "jsscan/1.0"})
        cevap = urllib.request.urlopen(istek, timeout=10)
        icerik = cevap.read().decode("utf-8", errors="replace")
        return icerik
        
    if not os.path.isfile(source):
        raise ValueError(
            "Alert: File not found, check the file path. "
            "If it is an internet address, it must begin with http:// or https://"
        )

    dosya = open(source, encoding="utf-8", errors="replace")
    icerik = dosya.read()
    dosya.close()
    return icerik

def location(text, pos):
    satir = text.count("\n", 0, pos) + 1               # öncesindeki \n sayısı + 1
    onceki_satir_sonu = text.rfind("\n", 0, pos)       
    sutun = pos - onceki_satir_sonu                   # satır başından uzaklık
    return str(satir) + ":" + str(sutun)


def entropy(s):
    if len(s) == 0:
        return 0.0

    sayac = {}
    for harf in s:
        if harf in sayac:
            sayac[harf] = sayac[harf] + 1
        else:
            sayac[harf] = 1
            
    toplam = 0.0
    for adet in sayac.values():
        p = adet / len(s)
        toplam = toplam - p * math.log2(p)
    return toplam


def looks_random(value):
    rakam_var = re.search(r"[0-9]", value) is not None
    harf_var = re.search(r"[A-Za-z]", value) is not None
    if not (rakam_var and harf_var):
        return False

    if entropy(value) >= ENTROPY_THRESHOLD:
        return True
    return False


def add_found(found, key, konum):
    if key in found:
        found[key].append(konum)
    else:
        found[key] = [konum]

# ---------------------------------------------------------------------
# 4) anda fonksiyon        
# ---------------------------------------------------------------------

def scan(text):
    # --- Endpoint'leri bul ---
    endpoints_found = {}   
    for eslesme in ENDPOINT.finditer(text):
        adres = eslesme.group(1)
        konum = location(text, eslesme.start(1))
        add_found(endpoints_found, adres, konum)

    # --- Bilinen secret türlerini bul ---
    secrets_found = {}     #
    for isim, desen in SECRETS.items():
        for eslesme in re.finditer(desen, text):
            if eslesme.groups():
                grup_no = 1
            else:
                grup_no = 0
            deger = eslesme.group(grup_no)
            konum = location(text, eslesme.start(grup_no))
            add_found(secrets_found, (isim, deger), konum)

    bilinen_degerler = []
    for (isim, deger) in secrets_found.keys():
        bilinen_degerler.append(deger)

    for eslesme in RANDOM_CANDIDATE.finditer(text):
        deger = eslesme.group(1)

        # Zaten bilinen bir secret ise atla
        zaten_var = False
        for b in bilinen_degerler:
            if deger in b or b in deger:
                zaten_var = True
                break
        if zaten_var:
            continue

        # Random ise listeye ekle
        if looks_random(deger):
            konum = location(text, eslesme.start(1))
            add_found(secrets_found, ("High Entropy String", deger), konum)

    # --listeye yap ---
    endpoint_listesi = []
    for adres in sorted(endpoints_found.keys()):
        endpoint_listesi.append({
            "value": adres,
            "locations": endpoints_found[adres],
        })

    secret_listesi = []
    for key in sorted(secrets_found.keys()):
        tur = key[0]
        deger = key[1]
        secret_listesi.append({
            "type": tur,
            "value": deger,
            "locations": secrets_found[key],
        })

    return {"endpoints": endpoint_listesi, "secrets": secret_listesi}

HELP = """Usage: python3 jsscan.py source [https://... or C:/User/...]

  source             JS URL or file path
  -l, --list FILE    A file where each line is a source
  -o, --output FILE  Output file (default: sonuc.txt)
  --json             JSON output
  -h, --help         Show this help screen"""


def prompt(words):
    # inputu oku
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


# ---------------------------------------------------------------------
# 6) ÇIKTIYI YAZI YAPMA
# ---------------------------------------------------------------------

def fmt_locs(locs):
    # Konum listesini yazıya çevirir. (5)
    limit = 5
    yazi = ", ".join(locs[:limit])
    if len(locs) > limit:
        yazi = yazi + " (+" + str(len(locs) - limit) + ")"
    return yazi


def render_text(results):
    satirlar = []
    tum_secretlar = set()   # aynı secret'ı iki kez saymamak için

    for source, sonuc in results.items():
        satirlar.append("")
        satirlar.append("== " + source)

        for e in sonuc["endpoints"]:
            satirlar.append("  [endpoint] " + e["value"] + "  @ " + fmt_locs(e["locations"]))

        for s in sonuc["secrets"]:
            satirlar.append(
                "  [secret]  " + s["type"] + ": " + s["value"] + "  @ " + fmt_locs(s["locations"])
            )
            tum_secretlar.add((s["type"], s["value"]))

    satirlar.append("")
    satirlar.append("[+] Toplam secret: " + str(len(tum_secretlar)))
    return "\n".join(satirlar)


# ---------------------------------------------------------------------
# 7) BAŞLANGIÇ
# ---------------------------------------------------------------------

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
            icerik = load(source)
            results[source] = scan(icerik)
        except (OSError, ValueError) as e:
            # Hata olursa uyar 
            print("[!] " + source + ": " + str(e), file=sys.stderr)

    # Çıktıyı hazırla
    if as_json:
        tum_secretlar = set()
        for sonuc in results.values():
            for s in sonuc["secrets"]:
                tum_secretlar.add((s["type"], s["value"]))
        results["_summary"] = {"total_secrets": len(tum_secretlar)}
        out = json.dumps(results, indent=2, ensure_ascii=False)
    else:
        out = render_text(results)

    print(out)

    # Dosyaya yaz
    dosya = open(output, "w", encoding="utf-8")
    dosya.write(out + "\n")
    dosya.close()
    print("\n[+] Sonuçlar yazıldı: " + output, file=sys.stderr)


if __name__ == "__main__":
    main()

# html sayfasından js dosyalarını bulup devam etme 
# endpoint kapsamını genişlet(api/v2/lists/pass gibi)
