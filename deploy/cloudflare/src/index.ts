import { DurableObject } from "cloudflare:workers";

const PORT = 8080;
const SIGTERM = 15;
const MINUTE = 60_000;

// The hub closes an idle work session after 30 minutes and sends held alerts
// after 10. Both are done before it is stopped.
const SLEEP_AFTER = 45 * MINUTE;

// How long one request waits for a hub that is starting.
const START_WAIT = 20_000;

// The hub uses up to 25 seconds to finish requests, save and send alerts.
const STOP_WAIT = 30_000;

// These are the only paths that may wake the hub, so that scanners don't.
const PATHS = [/^\/mcp$/, /^\/curator\/mcp$/, /^\/\.well-known\/oauth-/, /^\/oauth\//];

const later = (seconds: number): Response =>
	new Response("the hub is starting, try again shortly", {
		status: 503,
		headers: { "Retry-After": String(seconds) },
	});

async function digest(text: string): Promise<string> {
	const sum = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
	return [...new Uint8Array(sum).slice(0, 16)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ALERT_WEBHOOK_KEY is optional, and the owner sets it in the dashboard. It is
// not in cloudflare.config.ts, because a deploy fails when a secret named there
// has no value.
type Vars = Env & { ALERT_WEBHOOK_KEY?: string };

type Failures = { version: string; count: number; until: number };

/** Hub runs the one container that holds the hub. */
export class Hub extends DurableObject<Vars> {
	private starting: Promise<number> | undefined;
	private stopping: Promise<void> | undefined;
	private watching: Promise<void> | undefined;
	private current = false;
	private wasReady = false;
	private alarmSet = 0;

	private get container(): Container {
		const { container } = this.ctx;
		if (!container) {
			throw new Error("no container is configured");
		}
		return container;
	}

	async fetch(request: Request): Promise<Response> {
		if (!this.current || !this.container.running) {
			this.starting ??= this.ensure().finally(() => {
				this.starting = undefined;
			});
			const wait = await this.starting;
			if (wait > 0) {
				return later(wait);
			}
		}
		await this.stayAwake();
		const url = new URL(request.url);
		url.protocol = "http:";
		try {
			return await this.container.getTcpPort(PORT).fetch(new Request(url, request));
		} catch (error) {
			console.error("the hub did not answer", error);
			this.current = false;
			return later(5);
		}
	}

	/** alarm runs once nothing has asked for the hub for SLEEP_AFTER. */
	async alarm(): Promise<void> {
		await this.stop();
	}

	private async stayAwake(): Promise<void> {
		const now = Date.now();
		if (now - this.alarmSet > MINUTE) {
			this.alarmSet = now;
			await this.ctx.storage.setAlarm(now + SLEEP_AFTER);
		}
	}

	/** ensure starts the hub if need be. It returns the seconds to wait, or 0. */
	private async ensure(): Promise<number> {
		await this.stopping;
		const { container } = this;
		const image = container.images["hub"];
		if (!image) {
			throw new Error("the hub image is missing");
		}
		// A deploy with a new image, config or key replaces the running hub.
		const env: Record<string, string> = {
			HUB_JSON: this.env.HUB_JSON,
			SECRETS_JSON: this.env.SECRETS_JSON,
		};
		if (this.env.ALERT_WEBHOOK_KEY) {
			env["ALERT_WEBHOOK_KEY"] = this.env.ALERT_WEBHOOK_KEY;
		}
		const version = await digest([image, ...Object.values(env)].join("\n"));
		if (container.running && !this.current) {
			const running = await container.inspect();
			if (running?.labels?.["version"] !== version) {
				await this.stop();
			}
		}
		if (!container.running) {
			const failed = await this.ctx.storage.get<Failures>("failures");
			// A new version gets its own first try.
			if (failed?.version === version && failed.until > Date.now()) {
				return Math.ceil((failed.until - Date.now()) / 1000);
			}
			container.start({
				image,
				instance: "lite",
				enableInternet: true,
				env,
				labels: { version },
			});
			this.wasReady = false;
			this.watching = this.watch(version);
			this.ctx.waitUntil(this.watching);
		}
		// The alarm stops the hub. This is only for when the alarm fails.
		await container.setInactivityTimeout(SLEEP_AFTER + 15 * MINUTE);

		const deadline = Date.now() + START_WAIT;
		while (Date.now() < deadline) {
			if (!container.running) {
				await this.watching;
				return 5;
			}
			if (await this.healthy()) {
				this.wasReady = true;
				// Only now may a request skip this wait.
				this.current = true;
				await this.ctx.storage.delete("failures");
				return 0;
			}
			await scheduler.wait(200);
		}
		// It may be waiting for the last hub's lease to run out.
		return 5;
	}

	private async healthy(): Promise<boolean> {
		try {
			const res = await this.container
				.getTcpPort(PORT)
				.fetch("http://localhost/healthz", { signal: AbortSignal.timeout(1000) });
			return (await res.text()) === "ok\n";
		} catch {
			return false;
		}
	}

	/** failed spaces out the starts of a hub that cannot run. */
	private async failed(version: string): Promise<void> {
		const last = await this.ctx.storage.get<Failures>("failures");
		const count = last?.version === version ? last.count + 1 : 1;
		const seconds = Math.min(15 * 2 ** (count - 1), 600);
		const until = Date.now() + seconds * 1000;
		await this.ctx.storage.put<Failures>("failures", { version, count, until });
	}

	private async watch(version: string): Promise<void> {
		try {
			await this.container.monitor();
			console.log("the hub stopped");
		} catch (error) {
			console.error("the hub stopped with an error", error);
			if (!this.wasReady) {
				await this.failed(version);
			}
		}
	}

	/** stop lets the hub give up its lease before it ends. */
	private stop(): Promise<void> {
		this.current = false;
		this.stopping ??= this.end().finally(() => {
			this.stopping = undefined;
		});
		return this.stopping;
	}

	private async end(): Promise<void> {
		const { container } = this;
		if (!container.running) {
			return;
		}
		container.signal(SIGTERM);
		const deadline = Date.now() + STOP_WAIT;
		while (container.running && Date.now() < deadline) {
			await scheduler.wait(200);
		}
		if (container.running) {
			await container.destroy();
		}
	}
}

export default {
	async fetch(request, _env, ctx): Promise<Response> {
		const url = new URL(request.url);
		if (url.protocol !== "https:" && url.hostname !== "localhost") {
			return new Response("use https", { status: 403 });
		}
		if (!PATHS.some((p) => p.test(url.pathname))) {
			return new Response("not found", { status: 404 });
		}
		// Cloudflare sets CF-Connecting-IP itself. A caller's own copy of the
		// hub's header is replaced.
		const headers = new Headers(request.headers);
		headers.set("Hub-Client-Address", request.headers.get("CF-Connecting-IP") ?? "");
		return ctx.exports.Hub.getByName("hub").fetch(new Request(request, { headers }));
	},
} satisfies ExportedHandler<Env>;
