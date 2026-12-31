#!/usr/bin/env bash
# Installs the Wazuh manager 4.14 on Ubuntu (WSL) and connects it to this project.
#   sudo bash configs/wazuh/install.sh
# Can be run again safely. Downloads about 640 MB from packages.wazuh.com the first time.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run it with sudo."; exit 1; }
VERSION=4.14.12-1
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARE="$(cd "$HERE/../.." && pwd)/data/wazuh"
CONF=/var/ossec/etc/ossec.conf

if [ ! -d /var/ossec/etc ]; then
  apt-get update
  apt-get install -y gnupg curl
  curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update
  apt-get install -y "wazuh-manager=$VERSION"
  apt-mark hold wazuh-manager
fi

mkdir -p "$SHARE"
touch "$SHARE/xdr_events.json" "$SHARE/alerts_in.jsonl" "$SHARE/suricata_eve.json"
# the scripts may have Windows line endings after unzipping
sed 's/\r$//' "$HERE/xdr_phishing_rules.xml" > /var/ossec/etc/rules/xdr_phishing_rules.xml
sed 's/\r$//' "$HERE/custom-xdr" > /var/ossec/integrations/custom-xdr
chown wazuh:wazuh /var/ossec/etc/rules/xdr_phishing_rules.xml; chmod 660 /var/ossec/etc/rules/xdr_phishing_rules.xml
chown root:wazuh /var/ossec/integrations/custom-xdr; chmod 750 /var/ossec/integrations/custom-xdr

[ -f "$CONF.before-xdr" ] || cp -p "$CONF" "$CONF.before-xdr"
sed -i '/<!-- XDR phishing begin -->/,/<!-- XDR phishing end -->/d' "$CONF"
# not used here: the vulnerability feed needs 15 GB, and there is no Wazuh indexer
sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/s/<enabled>yes/<enabled>no/; /<indexer>/,/<\/indexer>/s/<enabled>yes/<enabled>no/' "$CONF"
json_file() { printf '  <localfile>\n    <location>%s</location>\n    <log_format>json</log_format>\n    <only-future-events>no</only-future-events>\n  </localfile>\n' "$1"; }
{
  echo "<!-- XDR phishing begin -->"
  echo "<ossec_config>"
  json_file "$SHARE/xdr_events.json"
  json_file "$SHARE/suricata_eve.json"
  json_file /var/log/suricata/eve.json
  echo "  <integration>"
  echo "    <name>custom-xdr</name>"
  echo "    <hook_url>$SHARE/alerts_in.jsonl</hook_url>"
  echo "    <group>suricata</group>"
  echo "    <alert_format>json</alert_format>"
  echo "  </integration>"
  echo "</ossec_config>"
  echo "<!-- XDR phishing end -->"
} >> "$CONF"

/var/ossec/bin/wazuh-analysisd -t
systemctl enable --quiet wazuh-manager
systemctl restart wazuh-manager
echo "Wazuh is running and connected to $SHARE"
