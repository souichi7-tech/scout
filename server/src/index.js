import { pathToFileURL } from "node:url";

import { loadConfig } from "./config.js";
import { createServer } from "./server.js";

export function startServer(env = process.env) {
  const config = loadConfig(env);
  const server = createServer({ config });

  const shutdown = () => {
    server.close(() => process.exit(0));
    server.closeAllConnections?.();
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);

  server.listen(config.port, () => {
    const address = server.address();
    process.stderr.write(
      `${JSON.stringify({
        event: "listening",
        port: typeof address === "object" && address ? address.port : config.port,
      })}\n`,
    );
  });
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    startServer();
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ event: "startup_failed", message: error.message })}\n`);
    process.exit(1);
  }
}
