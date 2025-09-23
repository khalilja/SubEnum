#!/bin/bash

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

echo -e "${CYAN}"
echo "███████╗██╗   ██╗██████╗ ███████╗███╗   ██╗██╗   ██╗███╗   ███╗"
echo "██╔════╝██║   ██║██╔══██╗██╔════╝████╗  ██║██║   ██║████╗ ████║"
echo "███████╗██║   ██║██████╔╝█████╗  ██╔██╗ ██║██║   ██║██╔████╔██║"
echo "╚════██║██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║██║   ██║██║╚██╔╝██║"
echo "███████║╚██████╔╝██████╔╝███████╗██║ ╚████║╚██████╔╝██║ ╚═╝ ██║"
echo "╚══════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝"
echo -e "${NC}"
echo -e "${BLUE}Advanced Subdomain Enumeration Tool${NC}"
echo -e "${CYAN}Installation Script${NC}"
echo "=================================================================="

# Check if Go is installed
if ! command -v go &> /dev/null; then
    echo -e "${RED}Go is not installed!${NC}"
    echo -e "${YELLOW}Please install Go from: https://golang.org/dl/${NC}"
    exit 1
fi
echo -e "${GREEN}Go is installed.${NC}"

# Install dependencies
echo -e "${BLUE}Installing dependencies...${NC}"
go mod tidy

# Build the tool
echo -e "${BLUE}Building SubEnum...${NC}"
go build -ldflags "-s -w" -o subenum main.go

if [ $? -eq 0 ]; then
    echo -e "${GREEN}Build successful!${NC}"
    chmod +x subenum
    echo ""
    echo -e "${CYAN}INSTALLATION COMPLETE!${NC}"
    echo "=================================================================="
    echo -e "${GREEN}Quick Start:${NC}"
    echo -e "   ${YELLOW}./subenum -d example.com${NC}"
    echo ""
    echo -e "${BLUE}For all options, run:${NC} ${YELLOW}./subenum -h${NC}"
    echo ""

    # Optional: Install globally
    read -p "Install 'subenum' globally to /usr/local/bin? (y/N): " response
    if [[ "$response" =~ ^([yY][eE][sS]|[yY])$ ]]; then
        if sudo mv subenum /usr/local/bin/; then
            echo -e "${GREEN}Installed to /usr/local/bin/subenum${NC}"
            echo -e "${GREEN}You can now run 'subenum' from anywhere!${NC}"
        else
            echo -e "${RED}Could not install globally. Permission denied?${NC}"
            echo -e "${YELLOW}Your binary is here: $(pwd)/subenum${NC}"
        fi
    fi
else
    echo -e "${RED}Build failed!${NC}"
    exit 1
fi