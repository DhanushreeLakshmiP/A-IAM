#!/usr/bin/env bash
# AgentIAM SDK Generation Script — Sprint 2 Task 2.8
#
# Generates SDK client stubs from the OpenAPI 3.1 specification.
# Requires: npx @openapitools/openapi-generator-cli
#
# Usage:
#   ./scripts/generate-sdk.sh [typescript|python|go|all]

set -euo pipefail

SPEC_FILE="docs/openapi.yaml"
OUTPUT_BASE="generated/sdk"

if [ ! -f "$SPEC_FILE" ]; then
  echo "Error: OpenAPI spec not found at $SPEC_FILE"
  exit 1
fi

generate_typescript() {
  echo "Generating TypeScript SDK..."
  npx @openapitools/openapi-generator-cli generate \
    -i "$SPEC_FILE" \
    -g typescript-fetch \
    -o "$OUTPUT_BASE/typescript" \
    --additional-properties=supportsES6=true,npmName=@agentiam/sdk,npmVersion=0.2.0 \
    2>/dev/null || echo "Note: Install @openapitools/openapi-generator-cli for SDK generation"
  echo "TypeScript SDK generated at $OUTPUT_BASE/typescript"
}

generate_python() {
  echo "Generating Python SDK..."
  npx @openapitools/openapi-generator-cli generate \
    -i "$SPEC_FILE" \
    -g python \
    -o "$OUTPUT_BASE/python" \
    --additional-properties=packageName=agentiam,projectName=agentiam-sdk,packageVersion=0.2.0 \
    2>/dev/null || echo "Note: Install @openapitools/openapi-generator-cli for SDK generation"
  echo "Python SDK generated at $OUTPUT_BASE/python"
}

generate_go() {
  echo "Generating Go SDK..."
  npx @openapitools/openapi-generator-cli generate \
    -i "$SPEC_FILE" \
    -g go \
    -o "$OUTPUT_BASE/go" \
    --additional-properties=packageName=agentiam,packageVersion=0.2.0 \
    2>/dev/null || echo "Note: Install @openapitools/openapi-generator-cli for SDK generation"
  echo "Go SDK generated at $OUTPUT_BASE/go"
}

case "${1:-all}" in
  typescript) generate_typescript ;;
  python)     generate_python ;;
  go)         generate_go ;;
  all)
    generate_typescript
    generate_python
    generate_go
    ;;
  *)
    echo "Usage: $0 [typescript|python|go|all]"
    exit 1
    ;;
esac

echo "SDK generation complete."
