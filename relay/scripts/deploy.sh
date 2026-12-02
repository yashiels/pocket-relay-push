#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
node --input-type=module -e 'import fs from "node:fs"; if (JSON.parse(fs.readFileSync("wrangler.jsonc", "utf8").replace(/^\s*\/\/.*$/gm, "")).workers_dev !== false) { console.error("workers_dev must be false"); process.exit(1); }'
npm run check
npx wrangler deploy --dry-run
# Only invoke this script when deployment to the configured account is authorized.
exec npx wrangler deploy "$@"
