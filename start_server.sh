#!/usr/bin/env bash
# start_server.sh
# ---------------
# Start a local read-only HTTP server for the testserve web UI.
# This is used by the WebAuthn demo client at http://127.0.0.1:8000
# Note: The url needs to be opened as "localhost"

echo "Starting local HTTP server at http://localhost:8000 (serving from testserve/)"
echo "Make sure to open the URL as http://localhost:8000 in your browser, not the IP address, to avoid CORS issues with WebAuthn."
 
echo "Press Ctrl+C to stop the server when done."

python3 -m http.server -d testserve/ -b 127.0.0.1 8000


