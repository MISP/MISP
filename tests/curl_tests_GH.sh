#!/usr/bin/env bash

set -e
set -x

AUTH="$1"
HOST="$2"

# Check if user is logged
curl -sS -i -H "Authorization: $AUTH" -H "Accept: application/json" -X GET http://${HOST}/servers/getVersion
# Earlier suites use up event ids even when they roll back: take the new id
EVENT_ID=$(curl -sS -H "Accept: application/json" -H "content-type: application/json" -H "Authorization: $AUTH" --data "@event.json" -X POST http://${HOST}/events | python3 -c 'import json, sys; print(json.load(sys.stdin)["Event"]["id"])')
test -n "$EVENT_ID"
curl -sS -H "Authorization: $AUTH"  -X GET http://${HOST}/events/csv/download/${EVENT_ID}/ignore:1 | sed -e 's/^M//g' | cut -d, -f2 --complement | sort > 1.csv
cat 1.csv
cut -d, -f2 --complement event.csv | sort > compare.csv
diff compare.csv 1.csv
# Test alert email generating
sudo -u www-data ../app/Console/cake Event testEventNotificationEmail ${EVENT_ID} 1 > /dev/null
# Delete created event
curl -sS -i -H "Accept: application/json" -H "content-type: application/json" -H "Authorization: $AUTH" -X POST http://${HOST}/events/delete/${EVENT_ID}
