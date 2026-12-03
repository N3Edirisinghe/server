import { loadConfig } from './config.js';
import { createSignalingServer } from './signalingServer.js';

const config = loadConfig();
const { server } = createSignalingServer(config);

server.listen(config.port, config.host, () => {
  console.log(
    JSON.stringify({
      ts: new Date().toISOString(),
      level: 'info',
      event: 'server_started',
      host: config.host,
      port: config.port,
      turnConfigured: config.turnUrls.length > 0 && Boolean(config.turnSharedSecret),
    })
  );
});
