import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    // The offline suite must never reach the network or need a key.
    env: { ANTHROPIC_API_KEY: "" },
  },
});
