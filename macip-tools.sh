#!/bin/bash
# MacIP Tools - OSINT Network Tool for Linux
# Simple CLI with menu-based interface

VERSION="1.0.0"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# OSINT tool path
TOOL_PATH="/usr/local/bin/osint-net.py"

# Check if Python3 is available
check_python() {
    if ! command -v python3 &> /dev/null; then
        echo -e "${RED}E: python3 tidak terinstall. Silakan install dulu: sudo apt install python3${NC}"
        exit 1
    fi
}

# Check if tool exists
check_tool() {
    if [ ! -f "$TOOL_PATH" ]; then
        echo -e "${RED}E: osint-net.py tidak ditemukan di $TOOL_PATH${NC}"
        echo -e "${YELLOW}Cara install: curl -fsSL https://raw.githubusercontent.com/defin-nugraha/osint-net/main/install.sh | bash${NC}"
        exit 1
    fi
}

# Update OUI database
update_database() {
    echo -e "${BLUE}[*] Memperbarui database OUI IEEE...${NC}"
    python3 "$TOOL_PATH" update
    echo ""
}

# MAC Info
menu_mac_info() {
    while true; do
        echo -e "${BOLD}${BLUE}==================================${NC}"
        echo -e "${BOLD}${BLUE}   Pilihan: 1. MAC Info${NC}"
        echo -e "${BOLD}${BLUE}==================================${NC}"
        read -p "Masukkan MAC address (H: H: H: H: H: H, tekan X untuk kembali): " mac_input

        # Check if user wants to go back
        if [[ "$mac_input" == "X" ]] || [[ "$mac_input" == "x" ]]; then
            return
        fi

        # Check if empty
        if [ -z "$mac_input" ]; then
            echo -e "${RED}E: Masukkan MAC address!${NC}"
            continue
        fi

        # Update database if needed
        if [ ! -f "$HOME/.cache/osint-net/oui.db" ]; then
            update_database
        fi

        # Run MAC lookup
        echo ""
        python3 "$TOOL_PATH" mac "$mac_input"
        echo ""
        echo -e "${YELLOW}Tekan Enter untuk lanjut...${NC}"
        read
    done
}

# IP Scan (LAN)
menu_ip_scan() {
    while true; do
        echo -e "${BOLD}${BLUE}==================================${NC}"
        echo -e "${BOLD}${BLUE}   Pilihan: 2. IP Scan (LAN)${NC}"
        echo -e "${BOLD}${BLUE}==================================${NC}"
        echo -e "${BLUE}Guna password 'sudo' untuk scan yang lebih lengkap (tampilkan MAC & Vendor semua device)${NC}"
        echo ""

        # Check if sudo
        check_sudo() {
            if sudo -n free &> /dev/null; then
                return 0
            else
                return 1
            fi
        }

        if check_sudo; then
            echo -e "${GREEN}Loopindicator钓鱼warmguna sudo - akan scan yang lengkap${NC}"
            sudo python3 "$TOOL_PATH" scan
        else
            read -p "Masukkan password sudo untuk scan lengkap (MAC & Vendor semua): " -s sudo_pass
            if [[ -n "$sudo_pass" ]]; then
                echo "$sudo_pass" | sudo -S python3 "$TOOL_PATH" scan
            else
                echo -e "${YELLOW}*: Scan tanpa sudo (hanya ARP table lokal)${NC}"
                python3 "$TOOL_PATH" scan
            fi
        fi

        echo ""
        echo -e "${YELLOW}Tekan Enter untuk lanjut...${NC}"
        read
    done
}

# Show menu
show_menu() {
    while true; do
        clear
        echo -e "${BOLD}${BLUE}==================================${NC}"
        echo -e "${BOLD}${GREEN}   MACIP Tools v$VERSION${NC}"
        echo -e "${BOLD}${BLUE}==================================${NC}"
        echo ""
        echo -e "${BOLD} 1. ${YELLOW}MAC Info${NC}  - Cek vendor & tip device dari MAC address"
        echo -e "  2. ${YELLOW}IP Scan (LAN)${NC} - Scan jaringan lokal, lihat semua device + MAC"
        echo -e ""
        echo -e "  3. ${YELLOW}Update Database${NC} - Update database vendor (butuh internet)"
        echo -e "  4. ${YELLOW}Keluar${NC} - Exit tools"
        echo ""
        read -p "Pilih menu (1-4): " choice

        case $choice in
            1)
                menu_mac_info
                ;;
            2)
                menu_ip_scan
                ;;
            3)
                update_database
                ;;
            4)
                echo -e "${GREEN}Keluar...${NC}"
                exit 0
                ;;
            *)
                echo -e "${RED}Pilihan tidak valid!${NC}"
                sleep 1
                ;;
        esac
    done
}

# Main
main() {
    check_python
    check_tool

    # Try to update database
    if ! [ -f "$HOME/.cache/osint-net/oui.db" ]; then
        echo -e "${BLUE}Database OUI belum terinstall. Memulai update...${NC}"
        update_database
    fi

    show_menu
}

main