import { createApp } from './app.js';
const app = createApp();
const port = +process.env.PORT || 3000;
app.server.listen(port, '0.0.0.0', () => console.log(`OfferTrust listening on :${port} (${app.cfg.prod ? 'production' : 'development'})`));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => app.close().then(() => process.exit(0)));
