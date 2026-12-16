#!/bin/bash
# ============================================================
# StegXtract v2.2 — Kali Linux / Debian / Ubuntu Auto-Setup
# ============================================================
# Usage: chmod +x setup_kali.sh && sudo ./setup_kali.sh

set -e

echo ""
echo "  ╔══════════════════════════════════════════════════╗"
echo "  ║  StegXtract v2.2 — Auto Setup (Kali/Debian)     ║"
echo "  ╚══════════════════════════════════════════════════╝"
echo ""

# Colors
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

info() { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
fail() { echo -e "${RED}[-]${NC} $1"; }

# Check root
if [ "$EUID" -ne 0 ]; then
    fail "Please run as root: sudo ./setup_kali.sh"
    exit 1
fi

# Update
info "Updating package lists..."
apt update -qq

# Install system packages
info "Installing system tools..."
apt install -y -qq \
    steghide \
    outguess \
    foremost \
    binwalk \
    libimage-exiftool-perl \
    pngcheck \
    imagemagick \
    python3 \
    python3-pip \
    python3-venv \
    git \
    ffmpeg \
    2>/dev/null || warn "Some packages failed (non-critical)"

# Install stegseek
if ! command -v stegseek &>/dev/null; then
    info "Installing stegseek..."
    STEGSEEK_URL="https://github.com/RickdeJager/stegseek/releases/latest/download/stegseek_0.6-1.deb"
    wget -q "$STEGSEEK_URL" -O /tmp/stegseek.deb 2>/dev/null && \
        dpkg -i /tmp/stegseek.deb 2>/dev/null && \
        rm -f /tmp/stegseek.deb || warn "stegseek install failed (optional)"
else
    info "stegseek already installed"
fi

# Install zsteg (Ruby gem)
if ! command -v zsteg &>/dev/null; then
    info "Installing zsteg..."
    apt install -y -qq ruby ruby-dev 2>/dev/null
    gem install zsteg 2>/dev/null || warn "zsteg install failed (optional)"
else
    info "zsteg already installed"
fi

# Install Python dependencies
info "Installing Python packages..."
# Requirements are quoted: an unquoted ">=" is a shell redirection.
pip3 install --quiet --break-system-packages \
    "Pillow>=10.0.0" \
    "numpy>=1.24.0" \
    "scipy>=1.10.0" \
    "fpdf2>=2.7.0" \
    "colorama>=0.4.6" \
    "matplotlib>=3.5.0" \
    "flask>=2.2" \
    "pyyaml>=6.0" \
    2>/dev/null || pip3 install --quiet \
    Pillow numpy scipy fpdf2 colorama matplotlib flask pyyaml

# Optional: stegoveritas
info "Installing stegoveritas (optional)..."
pip3 install --quiet --break-system-packages stegoveritas 2>/dev/null || \
    pip3 install --quiet stegoveritas 2>/dev/null || \
    warn "stegoveritas install failed (optional)"

# Verify
echo ""
info "Verifying installations..."
echo ""

check_tool() {
    if command -v "$1" &>/dev/null; then
        echo -e "  ${GREEN}✓${NC} $1"
    else
        echo -e "  ${RED}✗${NC} $1 (not found)"
    fi
}

check_tool steghide
check_tool stegseek
check_tool zsteg
check_tool outguess
check_tool foremost
check_tool binwalk
check_tool exiftool
check_tool pngcheck
check_tool strings
check_tool identify
check_tool ffmpeg

echo ""
info "Python packages:"
python3 -c "
import importlib
for pkg in ['PIL', 'numpy', 'scipy', 'fpdf', 'colorama', 'matplotlib', 'flask']:
    try:
        importlib.import_module(pkg)
        print(f'  \033[0;32m✓\033[0m {pkg}')
    except ImportError:
        print(f'  \033[0;31m✗\033[0m {pkg}')
"

echo ""
echo "  ╔══════════════════════════════════════════════════╗"
echo "  ║  ✓ StegXtract setup complete!                    ║"
echo "  ║                                                  ║"
echo "  ║  Run: python3 stegxtract.py image.png            ║"
echo "  ║  Web: python3 web_ui.py                          ║"
echo "  ╚══════════════════════════════════════════════════╝"
echo ""
