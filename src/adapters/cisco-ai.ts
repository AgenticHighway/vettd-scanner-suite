import type {CiscoAiScannerConfig} from "../config/schema.js";
import type {AssetFinding} from "../contract/asset-finding.js";
import type {ScannerInput, ScannerOutput, SkillScanner} from "../contract/scanner.js";
import {redactSecrets} from "../system1/redact.js";

/**
 * Cisco's optional LLM judge, behind the same shim as the rules scanner but a scanner of its own:
 * it costs money per scan and its answers can differ between runs, so it must never be mistaken for
 * the `cisco` run. `optIn` keeps it out of every job that does not ask for it by name.
 */
export const CISCO_AI_SOURCE_ID = "cisco-ai";

const MAX_DETAIL_LENGTH = 4096;

interface ShimFinding {
	ruleId: string;
	severity: string;
	title: string;
	description: string;
	filePath?: string | null;
	line?: number | null;
}

interface ShimReply {
	findings: ShimFinding[];
	/** Files the model saw only as excerpts, and files it never saw. */
	partlyRead: string[];
	unread: string[];
	usage?: Record<string, number> | null;
	model?: string;
	version?: string;
}

const SEVERITY: Record<string, AssetFinding["severity"]> = {
	CRITICAL: "critical",
	HIGH: "high",
	MEDIUM: "medium",
	LOW: "low",
	INFO: "info",
	SAFE: "info",
};

function toFinding(f: ShimFinding): AssetFinding {
	const where = f.filePath ? `${f.filePath}${f.line ? `:${f.line}` : ""} — ` : "";
	return {
		category: "security",
		label: f.title,
		detail: `${where}${f.description}`.slice(0, MAX_DETAIL_LENGTH),
		severity: SEVERITY[f.severity] ?? "medium",
		...(f.filePath ? {filepath: f.filePath} : {}),
		source: CISCO_AI_SOURCE_ID,
		ruleId: f.ruleId,
		derivation: "inferred",
	};
}

function output(status: "success" | "errored", startedAt: number, rest: {findings?: AssetFinding[]; error?: string; reply?: ShimReply; unread?: string[]} = {}): ScannerOutput {
	const {findings = [], error, reply, unread} = rest;
	return {
		findings,
		run: {
			source: CISCO_AI_SOURCE_ID,
			version: reply?.version,
			status,
			findingCount: findings.length,
			criticalCount: findings.filter((f) => f.severity === "critical").length,
			highCount: findings.filter((f) => f.severity === "critical" || f.severity === "high").length,
			rawReport: reply ? {model: reply.model ?? null, usage: reply.usage ?? null, partlyRead: reply.partlyRead, unread} : undefined,
			error,
			durationMs: Date.now() - startedAt,
			scannedAt: new Date(startedAt),
		},
	};
}

export function createCiscoAiScanner(cfg: CiscoAiScannerConfig): SkillScanner {
	return {
		id: CISCO_AI_SOURCE_ID,
		optIn: true,

		/** The shim must be up and have a model configured; otherwise the run is skipped. */
		async available(): Promise<boolean> {
			try {
				const res = await fetch(`${cfg.shimUrl}/health`, {signal: AbortSignal.timeout(cfg.healthTimeoutMs)});
				return res.ok && ((await res.json()) as {ai?: boolean}).ai === true;
			} catch {
				return false;
			}
		},

		async scan(input: ScannerInput): Promise<ScannerOutput> {
			const startedAt = Date.now();
			// The text leaves for a model, so known secret formats are masked first, as for System 1.
			// A masked key block can hide any text between its markers, so such a file was read only in part.
			const files: Record<string, string> = {};
			const masked: string[] = [];
			for (const [name, original] of input.textFiles) {
				if (!name) continue;
				const {text, counts} = redactSecrets(original);
				files[name] = text;
				if (counts["private-key"]) masked.push(name);
			}
			let response: Response;
			try {
				response = await fetch(`${cfg.shimUrl}/scan-ai`, {
					method: "POST",
					headers: {"Content-Type": "application/json"},
					body: JSON.stringify({files}),
					signal: AbortSignal.timeout(cfg.scanTimeoutMs),
				});
			} catch (err) {
				const isTimeout = err instanceof Error && err.name === "TimeoutError";
				return output("errored", startedAt, {error: isTimeout ? "shim request timed out" : String(err)});
			}
			if (!response.ok) {
				const error = response.status === 504 ? "shim ended an AI scan that timed out" : `AI scan failed (${response.status})`;
				return output("errored", startedAt, {error});
			}
			let reply: ShimReply;
			try {
				reply = (await response.json()) as ShimReply;
			} catch {
				return output("errored", startedAt, {error: "shim response parse failed"});
			}
			// A reply without findings is a broken reply, never a clean skill.
			if (!Array.isArray(reply.findings)) return output("errored", startedAt, {error: "shim reply has no findings list"});
			// Nor is one that doesn't say what went unread: a file nobody read must never look checked.
			if (!Array.isArray(reply.unread) || !Array.isArray(reply.partlyRead)) return output("errored", startedAt, {error: "shim reply does not say which files went unread"});
			// Files that aren't text never reach the shim, so nothing read them either.
			const unread = [...new Set([...reply.unread, ...input.allPaths.filter((path) => !input.textFiles.has(path))])].sort();
			const partlyRead = [...new Set([...reply.partlyRead, ...masked])].filter((path) => !unread.includes(path)).sort();
			return output("success", startedAt, {findings: reply.findings.map(toFinding), reply: {...reply, partlyRead}, unread});
		},
	};
}
