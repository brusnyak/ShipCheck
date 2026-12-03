import 'dotenv/config'; // shipcheck-ignore: logger wired into backend/src/app.ts
import fs from 'node:fs/promises';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { createApp } from './backend/src/app.ts';
import { logger } from './backend/src/logger.ts';

const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';

async function startServer() {
  const app = createApp();

  if (isProduction) {
    const distDir = path.resolve(process.cwd(), 'dist');
    try {
      await fs.access(distDir);
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    } catch {
      logger.warn('dist/ not found; static assets not served', { distDir });
    }
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    logger.info(`ShipCheck server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  logger.error('Failed to start ShipCheck server:', { error: String(err) });
  process.exit(1);
});
