// Vercel serverless entry: every /api/* request is handled by the same app used for self-hosting.
import { createApp } from '../backend/src/app.js';

let app;
export default async function handler(req, res) {
  app ??= createApp({ frontendDir: process.cwd() });
  return app.handler(req, res);
}
