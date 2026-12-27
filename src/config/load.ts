import {readFileSync} from "node:fs";

import {parse} from "smol-toml";

import {
	DEFAULT_CISCO_AI_SCAN_TIMEOUT_MS,
	DEFAULT_CISCO_CONCURRENCY,
	DEFAULT_CISCO_QUEUE_DEPTH,
	DEFAULT_CISCO_SHIM_URL,
	DEFAULT_HEALTH_TIMEOUT_MS,
	DEFAULT_REVIEW_BUDGET_MS,
	DEFAULT_REVIEW_CONTEXT_LINES,
	DEFAULT_REVIEW_MIN_SEVERITY,
	DEFAULT_REVIEW_SOURCES,
	DEFAULT_SYSTEM1_MARGIN_THRESHOLD,
	DEFAULT_SYSTEM1_LOCATE_BUDGET_MS,
	DEFAULT_SYSTEM1_LOCATE_CONCURRENCY,
	DEFAULT_SYSTEM1_LOCATE_MAX_CALLS,
	DEFAULT_SYSTEM1_LOCATE_TARGET_LINES,
	DEFAULT_SYSTEM1_MAX_PARTS,
	DEFAULT_SYSTEM1_PART_CHARS,
	DEFAULT_SYSTEM1_MODEL,
	DEFAULT_SYSTEM1_TIMEOUT_MS,
	DEFAULT_MAX_BATCH_ITEMS,
	DEFAULT_MAX_CONCURRENT_JOBS,
	DEFAULT_SCANNER_TIMEOUT_MS,
	DEFAULT_TOTAL_DEADLINE_MS,
	DEFAULT_SCAN_TIMEOUT_MS,
	DEFAULT_SERVER_HOST,
	DEFAULT_SERVER_PORT,
	DEFAULT_SOCKET_TIMEOUT_MS,
	DEFAULT_VETTD_SHIM_URL,
	type ShimScannerConfig,
	type SuiteConfig,
} from "./schema.js";

export class ConfigError extends Error {}

// ─── Validation helpers ──────────────────────────────────────────────────────
// Hand-rolled on purpose: one small fixed schema does not justify a validation
// library. Every branch fails fast with a ConfigError naming the bad key.

function asTable(value: unknown, ctx: string): Record<string, unknown> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new ConfigError(`[${ctx}] must be a table`);
	}
	return value as Record<string, unknown>;
}

function optionalTable(parent: Record<string, unknown>, key: string, ctx: string): Record<string, unknown> {
	return parent[key] === undefined ? {} : asTable(parent[key], ctx);
}

function checkKeys(table: Record<string, unknown>, allowed: string[], ctx: string): void {
	for (const key of Object.keys(table)) {
		if (!allowed.includes(key)) {
			throw new ConfigError(`unknown key "${key}" in [${ctx}]`);
		}
	}
}

function readBool(table: Record<string, unknown>, key: string, fallback: boolean, ctx: string): boolean {
	const value = table[key];
	if (value === undefined) return fallback;
	if (typeof value !== "boolean") {
		throw new ConfigError(`[${ctx}] ${key} must be a boolean`);
	}
	return value;
}

function readPositiveInt(table: Record<string, unknown>, key: string, fallback: number, ctx: string): number {
	const value = table[key];
	if (value === undefined) return fallback;
	if (typeof value !== "number" || !Number.isInteger(value) || value <= 0) {
		throw new ConfigError(`[${ctx}] ${key} must be a positive integer`);
	}
	return value;
}

function readUnitInterval(table: Record<string, unknown>, key: string, fallback: number, ctx: string): number {
	const value = table[key];
	if (value === undefined) return fallback;
	if (typeof value !== "number" || !(value >= 0 && value <= 1)) {
		throw new ConfigError(`[${ctx}] ${key} must be a number between 0 and 1`);
	}
	return value;
}

type ReviewSeverity = "critical" | "high" | "medium" | "low";
const SEVERITIES: readonly ReviewSeverity[] = ["critical", "high", "medium", "low"];

function readSeverity(table: Record<string, unknown>, key: string, fallback: ReviewSeverity, ctx: string): ReviewSeverity {
	const value = table[key];
	if (value === undefined) return fallback;
	if (typeof value !== "string" || !SEVERITIES.includes(value as ReviewSeverity)) {
		throw new ConfigError(`[${ctx}] ${key} must be one of ${SEVERITIES.join(", ")}`);
	}
	return value as ReviewSeverity;
}

function readHost(table: Record<string, unknown>, key: string, fallback: string, ctx: string): string {
	const value = table[key];
	if (value === undefined) return fallback;
	if (typeof value !== "string" || value.length === 0) {
		throw new ConfigError(`[${ctx}] ${key} must be a non-empty string`);
	}
	return value;
}

function readUrl(table: Record<string, unknown>, key: string, fallback: string, ctx: string): string {
	const value = table[key];
	if (value === undefined) return fallback;
	if (typeof value !== "string") {
		throw new ConfigError(`[${ctx}] ${key} must be a string`);
	}
	try {
		new URL(value);
	} catch {
		throw new ConfigError(`[${ctx}] ${key} is not a valid URL: "${value}"`);
	}
	return value;
}

function readShimScanner(
	scanners: Record<string, unknown>,
	name: string,
	defaultShimUrl: string,
	defaultScanTimeoutMs: number = DEFAULT_SCAN_TIMEOUT_MS,
): ShimScannerConfig {
	const ctx = `scanners.${name}`;
	const table = optionalTable(scanners, name, ctx);
	return {
		enabled: readBool(table, "enabled", false, ctx),
		shimUrl: readUrl(table, "shim_url", defaultShimUrl, ctx),
		healthTimeoutMs: readPositiveInt(table, "health_timeout_ms", DEFAULT_HEALTH_TIMEOUT_MS, ctx),
		scanTimeoutMs: readPositiveInt(table, "scan_timeout_ms", defaultScanTimeoutMs, ctx),
	};
}

// ─── Public API ──────────────────────────────────────────────────────────────

export function parseConfig(toml: string): SuiteConfig {
	let parsed: unknown;
	try {
		parsed = parse(toml);
	} catch (err) {
		throw new ConfigError(`invalid TOML: ${err instanceof Error ? err.message : String(err)}`);
	}
	const root = asTable(parsed, "config");
	checkKeys(root, ["server", "jobs", "scanners", "review"], "top level");

	const server = optionalTable(root, "server", "server");
	checkKeys(server, ["host", "port"], "server");

	const jobs = optionalTable(root, "jobs", "jobs");
	checkKeys(jobs, ["max_concurrent", "scanner_timeout_ms", "max_batch_items", "total_deadline_ms"], "jobs");

	const scanners = optionalTable(root, "scanners", "scanners");
	checkKeys(scanners, ["vettd", "cisco", "cisco_ai", "socket", "system1"], "scanners");

	const cisco = optionalTable(scanners, "cisco", "scanners.cisco");
	checkKeys(
		cisco,
		["enabled", "shim_url", "health_timeout_ms", "scan_timeout_ms", "concurrency", "queue_depth"],
		"scanners.cisco",
	);
	const ciscoAi = optionalTable(scanners, "cisco_ai", "scanners.cisco_ai");
	checkKeys(ciscoAi, ["enabled", "shim_url", "health_timeout_ms", "scan_timeout_ms"], "scanners.cisco_ai");
	const vettd = optionalTable(scanners, "vettd", "scanners.vettd");
	checkKeys(vettd, ["enabled", "shim_url", "health_timeout_ms", "scan_timeout_ms"], "scanners.vettd");
	const socket = optionalTable(scanners, "socket", "scanners.socket");
	checkKeys(socket, ["enabled", "timeout_ms"], "scanners.socket");
	const system1 = optionalTable(scanners, "system1", "scanners.system1");
	checkKeys(
		system1,
		[
			"enabled", "model", "timeout_ms", "margin_threshold", "part_chars", "max_parts",
			"locate", "locate_target_lines", "locate_max_calls", "locate_concurrency", "locate_budget_ms",
		],
		"scanners.system1",
	);

	const review = optionalTable(root, "review", "review");
	checkKeys(review, ["enabled", "sources", "min_severity", "context_lines", "budget_ms"], "review");
	const rawSources = review.sources ?? DEFAULT_REVIEW_SOURCES;
	if (!Array.isArray(rawSources) || rawSources.some((s) => typeof s !== "string")) {
		throw new ConfigError(`[review] sources must be an array of strings`);
	}
	const minSeverity = readSeverity(review, "min_severity", DEFAULT_REVIEW_MIN_SEVERITY, "review");

	return {
		server: {
			host: readHost(server, "host", DEFAULT_SERVER_HOST, "server"),
			port: readPositiveInt(server, "port", DEFAULT_SERVER_PORT, "server"),
		},
		jobs: {
			maxConcurrent: readPositiveInt(jobs, "max_concurrent", DEFAULT_MAX_CONCURRENT_JOBS, "jobs"),
			scannerTimeoutMs: readPositiveInt(jobs, "scanner_timeout_ms", DEFAULT_SCANNER_TIMEOUT_MS, "jobs"),
			totalDeadlineMs: readPositiveInt(jobs, "total_deadline_ms", DEFAULT_TOTAL_DEADLINE_MS, "jobs"),
			maxBatchItems: readPositiveInt(jobs, "max_batch_items", DEFAULT_MAX_BATCH_ITEMS, "jobs"),
		},
		scanners: {
			vettd: readShimScanner(scanners, "vettd", DEFAULT_VETTD_SHIM_URL),
			cisco: {
				...readShimScanner(scanners, "cisco", DEFAULT_CISCO_SHIM_URL),
				concurrency: readPositiveInt(cisco, "concurrency", DEFAULT_CISCO_CONCURRENCY, "scanners.cisco"),
				queueDepth: readPositiveInt(cisco, "queue_depth", DEFAULT_CISCO_QUEUE_DEPTH, "scanners.cisco"),
			},
			ciscoAi: readShimScanner(scanners, "cisco_ai", DEFAULT_CISCO_SHIM_URL, DEFAULT_CISCO_AI_SCAN_TIMEOUT_MS),
			socket: {
				enabled: readBool(socket, "enabled", false, "scanners.socket"),
				timeoutMs: readPositiveInt(socket, "timeout_ms", DEFAULT_SOCKET_TIMEOUT_MS, "scanners.socket"),
			},
			system1: {
				enabled: readBool(system1, "enabled", false, "scanners.system1"),
				model: readHost(system1, "model", DEFAULT_SYSTEM1_MODEL, "scanners.system1"),
				timeoutMs: readPositiveInt(system1, "timeout_ms", DEFAULT_SYSTEM1_TIMEOUT_MS, "scanners.system1"),
				marginThreshold: readUnitInterval(system1, "margin_threshold", DEFAULT_SYSTEM1_MARGIN_THRESHOLD, "scanners.system1"),
				partChars: readPositiveInt(system1, "part_chars", DEFAULT_SYSTEM1_PART_CHARS, "scanners.system1"),
				maxParts: readPositiveInt(system1, "max_parts", DEFAULT_SYSTEM1_MAX_PARTS, "scanners.system1"),
				locate: {
					enabled: readBool(system1, "locate", true, "scanners.system1"),
					targetLines: readPositiveInt(system1, "locate_target_lines", DEFAULT_SYSTEM1_LOCATE_TARGET_LINES, "scanners.system1"),
					maxCalls: readPositiveInt(system1, "locate_max_calls", DEFAULT_SYSTEM1_LOCATE_MAX_CALLS, "scanners.system1"),
					concurrency: readPositiveInt(system1, "locate_concurrency", DEFAULT_SYSTEM1_LOCATE_CONCURRENCY, "scanners.system1"),
					budgetMs: readPositiveInt(system1, "locate_budget_ms", DEFAULT_SYSTEM1_LOCATE_BUDGET_MS, "scanners.system1"),
				},
			},
		},
		review: {
			enabled: readBool(review, "enabled", false, "review"),
			sources: rawSources as string[],
			minSeverity,
			contextLines: readPositiveInt(review, "context_lines", DEFAULT_REVIEW_CONTEXT_LINES, "review"),
			budgetMs: readPositiveInt(review, "budget_ms", DEFAULT_REVIEW_BUDGET_MS, "review"),
		},
	};
}

export function loadConfig(path: string): SuiteConfig {
	let raw: string;
	try {
		raw = readFileSync(path, "utf8");
	} catch {
		throw new ConfigError(
			`cannot read config file at ${path} — copy scanner-suite.example.toml to scanner-suite.toml and adjust`,
		);
	}
	return parseConfig(raw);
}
