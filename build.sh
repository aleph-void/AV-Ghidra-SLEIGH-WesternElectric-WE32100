#!/bin/bash
# Build script for WE32100 Ghidra processor extension
# Usage: ./build.sh /path/to/ghidra [/path/to/java_home]

set -e

GHIDRA_DIR="${1:?Usage: $0 /path/to/ghidra [/path/to/java_home]}"

if [ -n "$2" ]; then
    export JAVA_HOME="$2"
    export PATH="$JAVA_HOME/bin:$PATH"
fi

EXT_DIR="$(cd "$(dirname "$0")" && pwd)"
EXT_NAME="WE32100"

echo "Building $EXT_NAME extension..."
echo "  Ghidra: $GHIDRA_DIR"
echo "  Extension: $EXT_DIR"

# Find sleigh compiler
SLEIGH=""
for candidate in \
    "$GHIDRA_DIR/support/sleigh" \
    "$GHIDRA_DIR/support/sleigh.bat"; do
    if [ -x "$candidate" ]; then
        SLEIGH="$candidate"
        break
    fi
done

if [ -z "$SLEIGH" ]; then
    echo "Error: Cannot find sleigh compiler in $GHIDRA_DIR/support/"
    exit 1
fi

# Compile SLEIGH spec
echo "Compiling SLEIGH specification..."
"$SLEIGH" "$EXT_DIR/data/languages/WE32100.slaspec" \
          "$EXT_DIR/data/languages/WE32100.sla"

echo "SLEIGH compilation successful."

# Package extension
DIST_DIR="$EXT_DIR/dist"
mkdir -p "$DIST_DIR"
ZIPFILE="$DIST_DIR/${EXT_NAME}.zip"
rm -f "$ZIPFILE"

cd "$EXT_DIR"
zip -r "$ZIPFILE" \
    extension.properties \
    Module.manifest \
    data/ \
    -x "*.slaspec" "*.sinc" "data/languages/*.slaspec" "data/languages/*.sinc"

echo "Extension packaged: $ZIPFILE"
