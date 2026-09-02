#!/bin/bash
clear
echo ""
echo "  ============================================================"
echo "    ABH WORLDWIDE MULTIPURPOSE COMPANY"
echo "    Inventory & Sales Management System"
echo "  ============================================================"
echo ""

if ! command -v python3 &>/dev/null; then
    echo "  [ERROR] Python 3 is not installed."
    echo "  Download from: https://www.python.org"
    exit 1
fi

echo "  Installing dependencies..."
if ! pip3 install -r requirements.txt --quiet; then
    echo "  [WARNING] One or more optional packages failed to install (usually"
    echo "  just psycopg2-binary, only needed for the online/Postgres side -"
    echo "  this computer doesn't need it). Retrying with just what this"
    echo "  computer actually needs to run..."
    if ! pip3 install flask flask-sqlalchemy werkzeug pyscrypt requests --quiet; then
        echo ""
        echo "  [ERROR] Setup failed. Check your internet connection and try again."
        exit 1
    fi
fi

echo "  Starting server..."
echo ""
echo "  Once started, check the network address printed below."
echo "  Other devices on the same WiFi can use that address."
echo ""

python3 app.py
