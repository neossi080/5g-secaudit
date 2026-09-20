#!/bin/bash
set -e

if [ -z "$1" ] || [ -z "$2" ]; then
  echo "Usage: ./scan.sh <nom_coeur> <ip> [port_webui]"
  echo "Exemple: ./scan.sh open5gs 192.168.10.8 3000"
  exit 1
fi

CORE=$1
IP=$2
PORT=${3:-80}
OUTDIR="raw_outputs/$CORE"

mkdir -p "$OUTDIR"
echo "=== Scan de $CORE ($IP:$PORT) ==="

echo "--- Nmap ---"
sudo nmap -sV -sC "$IP" -oN "$OUTDIR/nmap.txt"

echo "--- WhatWeb ---"
whatweb --color=never "http://$IP:$PORT" > "$OUTDIR/whatweb.txt"

echo "--- Dirb ---"
dirb "http://$IP:$PORT/" -o "$OUTDIR/dirb.txt" || true

echo "--- Nikto ---"
nikto -h "http://$IP:$PORT" -o "$OUTDIR/nikto.txt"
# Correction du bug de double extension connu de nikto
if [ -f "$OUTDIR/nikto.txt.txt" ]; then
  mv "$OUTDIR/nikto.txt.txt" "$OUTDIR/nikto.txt"
fi

echo "--- Clickjacking ---"
python cli.py headers --url "http://$IP:$PORT" --write "$OUTDIR/clickjacking_result.txt"

echo "--- Audit BDD ---"
python cli.py db-audit --core "$CORE" --write "$OUTDIR" || true

echo "--- Regeneration du rapport ---"
python cli.py report --raw-outputs raw_outputs --output reports/

echo "=== Termine pour $CORE ==="
echo "N'oublie pas de completer manuellement : dictionary, bruteforce, sqli, nosqli, jwt, dirtraversal, dos"
