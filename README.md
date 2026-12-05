# Recon-Jsscan
Find endpoints and possible secrets in JavaScript files

## Install
    git clone https://github.com/oguzhan-00/Recon-Jsscan.git
    cd jsscan

## Usage
    python jsscan.py app.js
    python jsscan.py https://target.com/index.js
    python jsscan.py -l urls.txt --json > results.json

Secrets are printed unmasked. Do not share or commit your results.
Results are regex-based and may include false positives.

## Disclaimer
Use only on targets you are authorized to test.
