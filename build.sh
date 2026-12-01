#!/bin/sh
# Builds crowdsec2.wbm.gz from the crowdsec2 directory. Install it from
# Webmin Configuration -> Webmin Modules -> Install Module -> From uploaded file
set -e
cd "$(dirname "$0")"
chmod 755 crowdsec2/*.cgi crowdsec2/snapshot.pl
COPYFILE_DISABLE=1 tar --exclude .DS_Store -czf crowdsec2.wbm.gz crowdsec2
echo "Built $(pwd)/crowdsec2.wbm.gz"
