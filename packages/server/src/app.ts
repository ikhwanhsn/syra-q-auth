import express, { type ErrorRequestHandler } from "express";
import { createDemo, type DemoOptions } from "./demo.ts";
import { fromWeb } from "./express.ts";

/** The demo over HTTP. See demo.ts for why it must stay private. */
export function createDemoApp(options: DemoOptions) {
  const app = express();
  app.disable("x-powered-by");
  app.use(fromWeb(createDemo(options), () => true));
  const onError: ErrorRequestHandler = (err, _req, res, _next) => {
    console.error("request failed:", err?.name);
    res.status(500).json({ error: "internal" });
  };
  app.use(onError);
  return app;
}
