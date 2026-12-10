#!/usr/bin/env bash
# Download the corpora named in the proposal into data/raw/.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p data/raw && cd data/raw

SA=https://spamassassin.apache.org/old/publiccorpus
for f in 20030228_easy_ham.tar.bz2 20030228_easy_ham_2.tar.bz2 20030228_hard_ham.tar.bz2; do
  [ -f "$f" ] || curl -fsSLO "$SA/$f"
  tar xjf "$f"
done

NAZ=https://monkey.org/~jose/phishing
for y in 2022 2023 2024 2025; do
  [ -f "phishing-$y.mbox" ] || curl -fsSL -o "phishing-$y.mbox" "$NAZ/phishing-$y" || echo "skip $y"
done
ls -la
