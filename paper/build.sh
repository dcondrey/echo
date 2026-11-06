#!/bin/sh
# Build the paper into build/paper (ignored by git). Usage: research/paper/build.sh
set -eu
cd "$(dirname "$0")"
python3 make-figures.py >/dev/null
mkdir -p ../../build/paper
latexmk -pdf -interaction=nonstopmode -halt-on-error -outdir=../../build/paper echo-ccs.tex
