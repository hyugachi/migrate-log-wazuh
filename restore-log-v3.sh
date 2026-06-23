#!/bin/bash

#########################################################
# Wazuh Archive Restore v3
#########################################################

USER="admin"
PASS="testest"
HOST="https://localhost:9200"

CHUNK_SIZE=5000
MAX_RETRY=5

LOGFILE="restore_$(date +%F_%H%M%S).log"

FORCE_MODE=0
REPAIR_MODE=0

#########################################################

MONTH_NAME=$(basename "$(pwd)")
YEAR=$(basename "$(dirname "$(pwd)")")

case "$MONTH_NAME" in
    Jan) MONTH="01" ;;
    Feb) MONTH="02" ;;
    Mar) MONTH="03" ;;
    Apr) MONTH="04" ;;
    May) MONTH="05" ;;
    Jun) MONTH="06" ;;
    Jul) MONTH="07" ;;
    Aug) MONTH="08" ;;
    Sep) MONTH="09" ;;
    Oct) MONTH="10" ;;
    Nov) MONTH="11" ;;
    Dec) MONTH="12" ;;
    *)
        echo "[ERROR] Jalankan dari folder:"
        echo "/var/ossec/logs/alerts/YYYY/Mon"
        exit 1
        ;;
esac

#########################################################

restore_file() {

FILE="$1"

echo
echo "===================================================="
echo "[+] Processing : $FILE"
echo "===================================================="

if [ ! -f "$FILE" ]; then
    echo "[ERROR] File tidak ditemukan"
    return 1
fi

echo "[+] Checking gzip integrity..."

if ! gzip -t "$FILE" 2>/dev/null; then
    echo "[ERROR] Corrupted archive"
    echo "$(date) | $FILE | CORRUPTED" >> "$LOGFILE"
    return 1
fi

DAY=$(basename "$FILE" .json.gz | sed 's/ossec-alerts-//')

INDEX="wazuh-alerts-4.x-${YEAR}.${MONTH}.${DAY}"

echo "[+] Target index : $INDEX"

SOURCE_COUNT=$(zcat "$FILE" | wc -l)

CURRENT_COUNT=$(curl -s -k \
-u "$USER:$PASS" \
"$HOST/$INDEX/_count" \
| jq -r '.count // 0')

if [[ "$CURRENT_COUNT" =~ ^[0-9]+$ ]] && [ "$CURRENT_COUNT" -gt 0 ]; then

    if [ "$CURRENT_COUNT" -eq "$SOURCE_COUNT" ]; then

        echo
        echo "[SKIP] Already validated"
        echo "[SKIP] Docs : $CURRENT_COUNT"

        echo "$(date) | $FILE | SKIPPED VALIDATED" \
        >> "$LOGFILE"

        return 0
    fi

    if [ "$REPAIR_MODE" -eq 1 ]; then

        echo
        echo "[REPAIR] Count mismatch detected"
        echo "Source : $SOURCE_COUNT"
        echo "Index  : $CURRENT_COUNT"

        curl -s -k \
        -u "$USER:$PASS" \
        -X DELETE \
        "$HOST/$INDEX" >/dev/null

        echo "[REPAIR] Old index removed"

    elif [ "$FORCE_MODE" -eq 1 ]; then

        echo
        echo "[FORCE] Removing existing index"

        curl -s -k \
        -u "$USER:$PASS" \
        -X DELETE \
        "$HOST/$INDEX" >/dev/null

    else

        echo
        echo "[SKIP] Existing index found"
        echo "[SKIP] Docs : $CURRENT_COUNT"

        return 0

    fi

fi

echo "[+] Source events : $SOURCE_COUNT"

WORKDIR=$(mktemp -d)

echo "[+] Splitting into chunks..."

zcat "$FILE" | split -l $CHUNK_SIZE - "$WORKDIR/chunk_"

TOTAL_CHUNKS=$(find "$WORKDIR" -type f -name 'chunk_*' | wc -l)

echo "[+] Total chunks : $TOTAL_CHUNKS"

COUNTER=0

for CHUNK in "$WORKDIR"/chunk_*
do

    COUNTER=$((COUNTER+1))

    echo "[+] Chunk $COUNTER / $TOTAL_CHUNKS"

    NDJSON="${CHUNK}.ndjson"

    awk '
    {
        print "{\"index\":{}}"
        print $0
    }
    ' "$CHUNK" > "$NDJSON"

    SUCCESS=0

    for TRY in $(seq 1 $MAX_RETRY)
    do

        HTTP_CODE=$(curl -s -k \
            -o "$WORKDIR/response.json" \
            -w "%{http_code}" \
            -u "$USER:$PASS" \
            -H "Content-Type: application/x-ndjson" \
            -XPOST \
            "$HOST/$INDEX/_bulk?refresh=false" \
            --data-binary @"$NDJSON")

        CURL_EXIT=$?

        if [ "$CURL_EXIT" -ne 0 ]; then

            echo "    Retry $TRY/$MAX_RETRY (curl exit=$CURL_EXIT)"

            sleep 3
            continue
        fi

        if [ "$HTTP_CODE" != "200" ]; then

            echo "    Retry $TRY/$MAX_RETRY (HTTP=$HTTP_CODE)"

            sleep 3
            continue
        fi

        ERRORS=$(jq -r '.errors' "$WORKDIR/response.json" 2>/dev/null)

        if [ "$ERRORS" != "false" ]; then

            echo "    Retry $TRY/$MAX_RETRY (Bulk Error)"

            sleep 3
            continue
        fi

        SUCCESS=1
        break

    done

    if [ "$SUCCESS" -ne 1 ]; then

        echo
        echo "[FATAL] Chunk gagal permanen"
        echo "[FATAL] Chunk : $COUNTER"

        cp "$WORKDIR/response.json" \
        "failed_chunk_${COUNTER}.json" 2>/dev/null

        echo "$(date) | $FILE | FAILED CHUNK $COUNTER" \
        >> "$LOGFILE"

        rm -rf "$WORKDIR"

        return 1
    fi

    rm -f "$CHUNK"
    rm -f "$NDJSON"

done

echo
echo "[+] Refreshing index..."

curl -s -k \
-u "$USER:$PASS" \
-XPOST \
"$HOST/$INDEX/_refresh" >/dev/null

echo "[+] Waiting indexing settle..."

sleep 15

INDEX_COUNT=$(curl -s -k \
-u "$USER:$PASS" \
"$HOST/$INDEX/_count" \
| jq -r '.count')

echo
echo "===================================================="
echo "Source Events : $SOURCE_COUNT"
echo "Indexed Docs  : $INDEX_COUNT"
echo "===================================================="

if [ "$SOURCE_COUNT" -eq "$INDEX_COUNT" ]; then

    echo
    echo "[SUCCESS] VALIDATED 100%"

    echo "$(date) | $FILE | OK | $SOURCE_COUNT" \
    >> "$LOGFILE"

else

    DIFF=$((SOURCE_COUNT - INDEX_COUNT))

    echo
    echo "[FAILED] COUNT MISMATCH"
    echo "Missing Docs : $DIFF"

    echo "$(date) | $FILE | MISMATCH | Missing=$DIFF" \
    >> "$LOGFILE"

    rm -rf "$WORKDIR"

    return 1
fi

rm -rf "$WORKDIR"

return 0

}

#########################################################

if [ "$1" == "--file" ]; then

    if [ "$3" == "--force" ]; then
        FORCE_MODE=1
    fi

    restore_file "$2"

elif [ "$1" == "--all" ]; then

    if [ "$2" == "--repair" ]; then
        REPAIR_MODE=1
    fi

    if [ "$2" == "--force" ]; then
        FORCE_MODE=1
    fi

    SUCCESS=0
    FAILED=0

    for FILE in *.json.gz
    do

        restore_file "$FILE"

        if [ $? -eq 0 ]; then
            SUCCESS=$((SUCCESS+1))
        else
            FAILED=$((FAILED+1))
        fi

    done

    echo
    echo "===================================================="
    echo "FILES SUCCESS : $SUCCESS"
    echo "FILES FAILED  : $FAILED"
    echo "===================================================="

else

    echo
    echo "Usage:"
    echo
    echo "Single file:"
    echo "sudo bash restore-log.sh --file ossec-alerts-03.json.gz"
    echo
    echo "Force single file:"
    echo "sudo bash restore-log.sh --file ossec-alerts-03.json.gz --force"
    echo
    echo "Import all:"
    echo "sudo bash restore-log.sh --all"
    echo
    echo "Repair mismatch:"
    echo "sudo bash restore-log.sh --all --repair"
    echo
    echo "Force all:"
    echo "sudo bash restore-log.sh --all --force"
    echo

fi
