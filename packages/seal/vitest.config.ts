import { defineConfig } from "vitest/config";

import { coverage } from "../../scripts/web-coverage";

export default defineConfig({ test: { coverage } });
