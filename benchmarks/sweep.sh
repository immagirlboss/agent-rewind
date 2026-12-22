#!/bin/sh
set -eu
export PYTHONPATH=src
for args in '--duplicates 0 --change .1 --rounds 50 --writers 4' '--duplicates .25 --change .5 --rounds 10 --writers 16' '--duplicates .9 --change .001 --rounds 100 --writers 8'
do
  python benchmarks/profile.py tree $args
done
