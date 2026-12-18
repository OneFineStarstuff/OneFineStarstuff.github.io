import { defineConfig, globalIgnores } from "eslint/config"
import nextVitals from "eslint-config-next/core-web-vitals"

export default defineConfig([
  ...nextVitals,
  globalIgnores([".next/**", "out/**", "build/**", "next-env.d.ts"]),
  // Legacy executive-overlay prose preserves source punctuation verbatim.
  {
    files: ["app/docs/exec-overlay/**/*.tsx"],
    rules: { "react/no-unescaped-entities": "off" },
  },
])
