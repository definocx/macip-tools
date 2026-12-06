#!/bin/bash
# MacIP Tools - Auto Installer for Linux
set -e
REPO="defin-nugraha/macip-tools"
INSTALL_DIR="/usr/local/bin"
TOOL_NAME="macip"
echo "Installing MacIP Tools..."
if command -v apt &> /dev/null; then
    sudo apt update && sudo apt install -y python3 arp-scan nmap macchanger
elif command -v dnf &> /dev/null; then
    sudo dnf install -y python3 arp-scan nmap macchanger
elif command -v pacman &> /dev/null; then
    sudo pacman -S --noconfirm python arp-scan nmap macchanger
elif command -v zypper &> /dev/null; then
    sudo zypper install -y python3 arp-scan nmap macchanger
else
    echo "OS tidak didukung"
    exit 1
fi
TMP_DIR=$(mktemp -d)
cd "$TMP_DIR"
curl -fsSL "https://raw.githubusercontent.com/$REPO/main/osint-net.py" -o osint-net.py
curl -fsSL "https://raw.githubusercontent.com/$REPO/main/macip-tools.sh" -o macip-tools.sh
chmod +x macip-tools.sh
sudo cp macip-tools.sh "$INSTALL_DIR/$TOOL_NAME"
sudo cp osint-net.py "$INSTALL_DIR/osint-net.py"
cd / && rm -rf "$TMP_DIR"
echo "✅ Installed! Run: $TOOL_NAME"
