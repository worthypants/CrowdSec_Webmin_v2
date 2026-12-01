#!/bin/sh
# Builds crowdsec2.wbm.gz, installable from Webmin Configuration ->
# Webmin Modules -> Install Module -> From uploaded file
set -e
cd "$(dirname "$0")"
tmp=$(mktemp -d)
mkdir "$tmp/crowdsec2"
cp -R module.info config config.info defaultacl acl_security.pl \
      crowdsec2-lib.pl snapshot.pl world.txt ./*.cgi lang "$tmp/crowdsec2/"
chmod 755 "$tmp"/crowdsec2/*.cgi "$tmp/crowdsec2/snapshot.pl"
COPYFILE_DISABLE=1 tar -C "$tmp" -czf crowdsec2.wbm.gz crowdsec2
rm -rf "$tmp"
echo "Built $(pwd)/crowdsec2.wbm.gz"
