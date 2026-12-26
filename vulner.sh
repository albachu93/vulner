#!/bin/bash
#############################################################
# Project: VULNER
# Course: Penetration Testing (ZX301)
# Student name: Albachu
#############################################################




# ----------------------------
# 1.1 - Ask the user for the network to scan
# ----------------------------
read -p "Enter the network to scan (e.g. 192.168.220.0/24): " NETWORK

echo "[+] Network entered: $NETWORK"


# ----------------------------
# 1.2 - Ask the user for a name for the output directory
# ----------------------------
read -p "Enter a name for the output directory: " OUTPUT_NAME

echo "[+] Output directory name entered: $OUTPUT_NAME"


# ----------------------------
# 1.3 - Let the user choose Basic or Full
# ----------------------------
read -p "Choose scan mode - Basic or Full: " SCAN_MODE

echo "[+] Scan mode entered: $SCAN_MODE"


# ----------------------------
# 1.4 - Check that the input is valid
# ----------------------------

# Network must look like a CIDR block (A.B.C.D/prefix)
if [[ ! "$NETWORK" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]]; then
    echo "[!] '$NETWORK' is not a valid network in CIDR form (e.g. 192.168.220.0/24). Exiting."
    exit 1
fi

# The regex above only checks digit count, not value range - also verify each
# octet is 0-255 and the prefix is 0-32 (valid ranges for an IPv4 CIDR block)
IFS='/' read -r IP_PART PREFIX_PART <<< "$NETWORK"
IFS='.' read -r O1 O2 O3 O4 <<< "$IP_PART"
VALID_NETWORK=true
for OCTET in "$O1" "$O2" "$O3" "$O4"; do
    (( OCTET > 255 )) && VALID_NETWORK=false
done
(( PREFIX_PART > 32 )) && VALID_NETWORK=false

if [[ "$VALID_NETWORK" == false ]]; then
    echo "[!] '$NETWORK' has an out-of-range IP octet or prefix (each octet must be 0-255, prefix must be 0-32). Exiting."
    exit 1
fi

# Output directory name cannot be empty
if [[ -z "$OUTPUT_NAME" ]]; then
    echo "[!] Output directory name cannot be empty. Exiting."
    exit 1
fi

# Scan mode must be Basic or Full (not case-sensitive)
SCAN_MODE="$(echo "$SCAN_MODE" | tr '[:upper:]' '[:lower:]')"
if [[ "$SCAN_MODE" != "basic" && "$SCAN_MODE" != "full" ]]; then
    echo "[!] Scan mode must be 'Basic' or 'Full'. Exiting."
    exit 1
fi

echo "[+] Input confirmed: network=$NETWORK, output=$OUTPUT_NAME, mode=$SCAN_MODE"


# ----------------------------
# 1.3 (continued) - Create output directory and run the scans
# ----------------------------

# Create the output directory now that input is validated
mkdir -p "$OUTPUT_NAME"
echo "[+] Output directory created: $OUTPUT_NAME"

# TCP scan across the whole network, with service version detection
echo "[+] Starting TCP scan on $NETWORK ..."
nmap -sS -sV "$NETWORK" -oG "$OUTPUT_NAME/tcp_scan.gnmap" -oN "$OUTPUT_NAME/tcp_scan.txt"
echo "[+] TCP scan finished. Results saved in $OUTPUT_NAME/tcp_scan.txt"

# Extract only the IP addresses of hosts that were found "Up" in the TCP scan
LIVE_HOSTS=$(grep "Up" "$OUTPUT_NAME/tcp_scan.gnmap" | awk '{print $2}')
echo "[+] Live hosts found: $LIVE_HOSTS"

# UDP scan, but only on the hosts found live above (not the whole /24)
echo "[+] Starting UDP scan on live hosts only ..."
nmap -sU -sV --top-ports 20 $LIVE_HOSTS -oN "$OUTPUT_NAME/udp_scan.txt"
echo "[+] UDP scan finished. Results saved in $OUTPUT_NAME/udp_scan.txt"


# ----------------------------
# 2.2 - Password list: built-in or user-supplied
# ----------------------------

DEFAULT_PASSWORD_LIST="password.lst"

read -p "Use the built-in password list? (y/n): " USE_DEFAULT_LIST

if [[ "$USE_DEFAULT_LIST" =~ ^[Yy]$ ]]; then
    PASSWORD_LIST="$DEFAULT_PASSWORD_LIST"
    echo "[+] Using built-in password list: $PASSWORD_LIST"
else
    read -p "Enter the path to your password list: " PASSWORD_LIST
    echo "[+] Using custom password list: $PASSWORD_LIST"
fi

# Make sure the chosen password list actually exists before continuing
if [[ ! -f "$PASSWORD_LIST" ]]; then
    echo "[!] Password list file '$PASSWORD_LIST' not found. Exiting."
    exit 1
fi



# ----------------------------
# 5.1 - Creativity: optional multi-username check instead of one fixed username
# ----------------------------

USERNAME="msfadmin"
DEFAULT_USERNAME_LIST="username.lst"

read -p "Check multiple usernames instead of just '$USERNAME'? (y/n): " USE_USER_LIST

if [[ "$USE_USER_LIST" =~ ^[Yy]$ ]]; then
    if [[ ! -f "$DEFAULT_USERNAME_LIST" ]]; then
        echo "[!] Username list file '$DEFAULT_USERNAME_LIST' not found. Exiting."
        exit 1
    fi
    HYDRA_USER_FLAG="-L $DEFAULT_USERNAME_LIST"
    echo "[+] Using username list: $DEFAULT_USERNAME_LIST"
else
    HYDRA_USER_FLAG="-l $USERNAME"
    echo "[+] Using single username: $USERNAME"
fi



# ----------------------------
# 2.1 + 2.3 - Check for weak passwords on SSH, RDP, FTP, TELNET
# ----------------------------

# A function that checks one service for weak passwords on every host
# where that service's port was found open in the TCP scan.
check_weak_password() {
    local SERVICE_NAME="$1"     # name for display/output files, e.g. "ssh"
    local PORT_PATTERN="$2"     # pattern to grep in the gnmap file, e.g. "22/open"
    local HYDRA_PROTOCOL="$3"   # protocol keyword Hydra expects, e.g. "ssh"

    local HOSTS=$(grep "$PORT_PATTERN" "$OUTPUT_NAME/tcp_scan.gnmap" | awk '{print $2}')

    if [[ -z "$HOSTS" ]]; then
        echo "[+] No hosts found with $SERVICE_NAME open. Skipping."
        return
    fi

    for HOST in $HOSTS; do
        echo "[+] Checking $SERVICE_NAME on $HOST ..."
        timeout 60 hydra $HYDRA_USER_FLAG -P "$PASSWORD_LIST" "$HYDRA_PROTOCOL://$HOST" -o "$OUTPUT_NAME/hydra_${SERVICE_NAME}_${HOST}.txt"
    done
}

echo "[+] Starting weak password checks (user: $USERNAME) ..."

check_weak_password "ssh" "22/open" "ssh"
check_weak_password "ftp" "21/open" "ftp"
check_weak_password "telnet" "23/open" "telnet"
check_weak_password "rdp" "3389/open" "rdp"

echo "[+] Weak password checks finished."



# ----------------------------
# 3.1 + 3.2 - Map vulnerabilities (Full mode only): NSE + Searchsploit
# ----------------------------

if [[ "$SCAN_MODE" == "full" ]]; then
    echo "[+] Full mode selected - mapping vulnerabilities ..."

    # NSE vulnerability scripts against all live hosts
    nmap -sV --script vuln $LIVE_HOSTS -oN "$OUTPUT_NAME/nse_vuln.txt"
    echo "[+] NSE vulnerability scan finished. Results saved in $OUTPUT_NAME/nse_vuln.txt"

    # Pull the service/version strings already found by the TCP scan
    SERVICES=$(grep -oP '^\d+/tcp\s+open\s+\S+\s+\K.*' "$OUTPUT_NAME/tcp_scan.txt" | sort -u)

    echo "[+] Searching Searchsploit for known exploits ..."
    > "$OUTPUT_NAME/searchsploit_results.txt"
    while IFS= read -r SERVICE; do
        [[ -z "$SERVICE" ]] && continue
        echo "--- $SERVICE ---" >> "$OUTPUT_NAME/searchsploit_results.txt"
        searchsploit "$SERVICE" >> "$OUTPUT_NAME/searchsploit_results.txt"
    done <<< "$SERVICES"

    echo "[+] Searchsploit results saved in $OUTPUT_NAME/searchsploit_results.txt"
else
    echo "[+] Basic mode selected - skipping vulnerability mapping (section 3)."
fi


# ----------------------------
# 4.2 - Show the user everything that was found
# ----------------------------

echo ""
echo "=================================================="
echo "[+] Summary of all results found in $OUTPUT_NAME/"
echo "=================================================="

for RESULT_FILE in "$OUTPUT_NAME"/*; do
    echo ""
    echo "----- $RESULT_FILE -----"
    cat "$RESULT_FILE"
done

# ----------------------------
# 4.3 - Let the user search inside the results
# ----------------------------

read -p "Do you want to search inside the results? (y/n): " DO_SEARCH
if [[ "$DO_SEARCH" =~ ^[Yy]$ ]]; then
    read -p "Enter a search term: " SEARCH_TERM
    echo "[+] Searching for '$SEARCH_TERM' in $OUTPUT_NAME/ ..."
    grep -r "$SEARCH_TERM" "$OUTPUT_NAME"
fi

# ----------------------------
# 4.4 - Let the user save all results into a zip file
# ----------------------------

read -p "Do you want to save all results into a zip file? (y/n): " DO_ZIP
if [[ "$DO_ZIP" =~ ^[Yy]$ ]]; then
    zip -r "${OUTPUT_NAME}.zip" "$OUTPUT_NAME"
    echo "[+] Results saved to ${OUTPUT_NAME}.zip"
fi


