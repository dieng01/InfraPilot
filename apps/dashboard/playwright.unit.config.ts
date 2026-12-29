import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests/unit",
  testMatch: "**/*.spec.ts",
  reporter: "list",
  workers: 1,
});
