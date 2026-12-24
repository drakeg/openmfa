import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const api = process.env.OPENMFA_API_PROXY ?? "http://localhost:8000";
const proxy = { "/api": api, "/.well-known": api };

export default defineConfig({
  plugins: [react()],
  server: { host: true, port: 5173, proxy },
  // `vite preview` serves the built app for the browser tests and forwards the API like the dev server does.
  preview: { proxy },
});
