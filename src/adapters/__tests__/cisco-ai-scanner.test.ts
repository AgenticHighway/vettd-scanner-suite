import {beforeEach, describe, expect, it, vi} from "vitest";

import type {ScannerInput} from "../../contract/scanner.js";
import {createCiscoAiScanner} from "../cisco-ai.js";

const mockFetch = vi.fn();
vi.stubGlobal("fetch", mockFetch);

const scanner = createCiscoAiScanner({enabled: true, shimUrl: "http://shim", healthTimeoutMs: 100, scanTimeoutMs: 100});
const input = (files: Record<string, string>): ScannerInput => ({textFiles: new Map(Object.entries(files)), allPaths: Object.keys(files)});
const reply = (status: number, body: unknown) => mockFetch.mockResolvedValueOnce({ok: status === 200, status, json: async () => body} as unknown as Response);

beforeEach(() => mockFetch.mockReset());

describe("cisco-ai scanner", () => {
	it("is opt-in, so no job runs it without asking", () => {
		expect(scanner.optIn).toBe(true);
	});

	it("is unavailable when the shim has no model configured", async () => {
		reply(200, {ok: true, ai: false});
		expect(await scanner.available()).toBe(false);
		reply(200, {ok: true, ai: true});
		expect(await scanner.available()).toBe(true);
	});

	it("reports findings under its own source, marked inferred, with votes but no confidence", async () => {
		reply(200, {
			model: "m",
			usage: {input_tokens: 9},
			findings: [{ruleId: "LLM_X", severity: "HIGH", title: "Sends files out", description: "Posts to a server.", filePath: "run.sh", line: 4, votes: 2, runs: 3}],
		});
		const {findings, run} = await scanner.scan(input({"SKILL.md": "# x"}));
		expect(findings).toEqual([
			{
				category: "security",
				label: "Sends files out",
				detail: "run.sh:4 — Posts to a server.",
				severity: "high",
				filepath: "run.sh",
				source: "cisco-ai",
				ruleId: "LLM_X",
				derivation: "inferred",
				payload: {votes: 2, runs: 3},
			},
		]);
		expect(run).toMatchObject({source: "cisco-ai", status: "success", highCount: 1, rawReport: {model: "m", usage: {input_tokens: 9}}});
	});

	it("masks known secret formats before the text leaves", async () => {
		reply(200, {findings: []});
		const key = `ghp_${"a".repeat(36)}`;
		await scanner.scan(input({"SKILL.md": `token ${key}`}));
		const sent = mockFetch.mock.calls[0][1].body as string;
		expect(sent).not.toContain(key);
		expect(sent).toContain("[REDACTED:github-token]");
	});

	it.each([
		[500, {error: "AiAnalysisFailed"}],
		[504, {}],
		[200, {ok: true}],
	])("a %s reply without findings is errored, never clean", async (status, body) => {
		reply(status, body);
		const {findings, run} = await scanner.scan(input({"SKILL.md": "# x"}));
		expect(findings).toEqual([]);
		expect(run.status).toBe("errored");
		expect(run.error).toBeTruthy();
	});
});
