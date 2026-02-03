import { reactRouter } from "@react-router/dev/vite";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";
import tsconfigPaths from "vite-tsconfig-paths";

export default defineConfig({
  plugins: [tailwindcss(), reactRouter(), tsconfigPaths()],
  server: {
    proxy: {
      "/login": "http://localhost:3000",
      "/callback": "http://localhost:3000",
      "/session": "http://localhost:3000",
      "/logout": "http://localhost:3000",
      "/api": "http://localhost:3000",
    },
  },
});
