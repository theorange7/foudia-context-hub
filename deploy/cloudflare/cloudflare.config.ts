import { bindings, defineConfig, defineContainer, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

const hub = defineContainer({
	name: "context-hub",
	schedulingPolicy: "durable-object",
	images: { hub: { dockerfile: "./Dockerfile", buildContext: "../.." } },
});

export default defineConfig({
	worker: {
		name: "context-hub",
		compatibilityDate: "2026-12-17",
		entrypoint,
		workersDev: true,
		previewUrls: false,
		observability: { enabled: true, logs: { enabled: true } },
		env: {
			// hubctl cloudflare writes both.
			HUB_JSON: bindings.secret(),
			SECRETS_JSON: bindings.secret(),
		},
		exports: {
			Hub: exports.durableObject({ storage: "sqlite", container: hub }),
		},
	},
	containers: [hub],
});
