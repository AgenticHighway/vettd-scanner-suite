import {describe, expect, it, vi} from "vitest";

import type {ScannerInput, ScannerOutput, SkillScanner} from "../../../contract/scanner.js";
import {logger} from "../../../logger.js";
import {JobExecutor, OPT_IN_MAX_WAIT_MS} from "../executor.js";
import {InMemoryJobStore, type JobStore} from "../store.js";

const input: ScannerInput = {textFiles: new Map(), allPaths: []};

function successOutput(id: string): ScannerOutput {
	return {
		findings: [],
		run: {
			source: id,
			status: "success",
			findingCount: 0,
			criticalCount: 0,
			highCount: 0,
			scannedAt: new Date(),
		},
	};
}

function makeScanner(id: string, scan: () => Promise<ScannerOutput>): SkillScanner {
	return {id, available: async () => true, scan};
}

describe("JobExecutor", () => {
	it("submit returns a queued job synchronously", () => {
		const store = new InMemoryJobStore();
		const executor = new JobExecutor({
			store,
			scanners: [makeScanner("alpha", async () => successOutput("alpha"))],
			scannerTimeoutMs: 5000,
				totalDeadlineMs: 80_000,
			maxConcurrent: 2,
		});
		const job = executor.submit(input);
		expect(job.id).toBeTruthy();
		expect(store.get(job.id)).toBeDefined();
	});

	it("never invokes or reports a scanner the caller excluded (not merely hidden)", async () => {
		const store = new InMemoryJobStore();
		const gated = vi.fn(async () => successOutput("gated"));
		const available = vi.fn(async () => true);
		const executor = new JobExecutor({
			store,
			scanners: [makeScanner("alpha", async () => successOutput("alpha")), {id: "gated", available, scan: gated}],
			scannerTimeoutMs: 5000,
				totalDeadlineMs: 80_000,
			maxConcurrent: 2,
		});
		const job = executor.submit(input, ["gated"]);
		await executor.idle();
		expect(store.get(job.id)!.results!.map((r) => r.run.source)).toEqual(["alpha"]);
		expect(gated).not.toHaveBeenCalled();
		expect(available).not.toHaveBeenCalled();
	});

	it("runs a submitted job to completion with results attached", async () => {
		const store = new InMemoryJobStore();
		const executor = new JobExecutor({
			store,
			scanners: [makeScanner("alpha", async () => successOutput("alpha"))],
			scannerTimeoutMs: 5000,
				totalDeadlineMs: 80_000,
			maxConcurrent: 2,
		});
		const job = executor.submit(input);
		await executor.idle();
		const done = store.get(job.id)!;
		expect(done.status).toBe("completed");
		expect(done.results).toHaveLength(1);
		expect(done.results![0].run.source).toBe("alpha");
		expect(done.startedAt).toBeInstanceOf(Date);
		expect(done.finishedAt).toBeInstanceOf(Date);
	});

	// maxConcurrent is the OOM guard for the whole service — a second job
	// starting while the first still runs would defeat it.
	it("maxConcurrent=1 serializes jobs", async () => {
		const events: string[] = [];
		let releaseFirst!: () => void;
		const firstGate = new Promise<void>((resolve) => {
			releaseFirst = resolve;
		});
		let call = 0;
		const scanner = makeScanner("slow", async () => {
			const n = ++call;
			events.push(`start${n}`);
			if (n === 1) await firstGate;
			events.push(`end${n}`);
			return successOutput("slow");
		});
		const store = new InMemoryJobStore();
		const executor = new JobExecutor({store, scanners: [scanner], scannerTimeoutMs: 5000, totalDeadlineMs: 80_000, maxConcurrent: 1});

		executor.submit(input);
		executor.submit(input);

		await vi.waitFor(() => expect(events).toContain("start1"));
		expect(events).not.toContain("start2");

		releaseFirst();
		await executor.idle();
		expect(events).toEqual(["start1", "end1", "start2", "end2"]);
	});

	describe("opt-in scans", () => {
		/** An ordinary scanner that finishes at once and an opt-in one that holds its job until released. */
		function setup() {
			const started: string[] = [];
			const releases: Array<() => void> = [];
			const ordinary = makeScanner("ordinary", async () => {
				started.push("ordinary");
				return successOutput("ordinary");
			});
			const judge: SkillScanner = {
				...makeScanner("judge", async () => {
					started.push("judge");
					await new Promise<void>((resolve) => releases.push(resolve));
					return successOutput("judge");
				}),
				optIn: true
			};
			const store = new InMemoryJobStore();
			const executor = new JobExecutor({store, scanners: [ordinary, judge], scannerTimeoutMs: 5000, totalDeadlineMs: 80_000, maxConcurrent: 1});
			return {started, releases, store, executor, ask: () => executor.submit(input, ["ordinary"], ["judge"])};
		}

		it("never hold up an ordinary scan, and run one at a time", async () => {
			const {started, releases, store, executor, ask} = setup();
			ask();
			const second = ask();
			const ordinary = executor.submit(input);
			await vi.waitFor(() => expect(store.get(ordinary.id)!.status).toBe("completed"));
			expect(started).toEqual(["judge", "ordinary"]);
			releases[0]();
			await vi.waitFor(() => expect(releases).toHaveLength(2));
			releases[1]();
			await executor.idle();
			expect(store.get(second.id)!.status).toBe("completed");
		});

		it("are not run once their caller has given up waiting", async () => {
			const {started, releases, store, executor, ask} = setup();
			const now = vi.spyOn(Date, "now");
			ask();
			const late = ask();
			await vi.waitFor(() => expect(releases).toHaveLength(1));
			now.mockReturnValue(Date.now() + OPT_IN_MAX_WAIT_MS + 1);
			releases[0]();
			await executor.idle();
			now.mockRestore();
			expect(store.get(late.id)).toMatchObject({status: "failed", error: expect.stringContaining("too many")});
			expect(started).toEqual(["judge"]);
		});
	});

	// runScanners never throws, so "failed" is reserved for infrastructure
	// surprises — those must land as a failed job, not an unhandled rejection.
	it("marks the job failed when infrastructure throws", async () => {
		const logSpy = vi.spyOn(logger, "error").mockImplementation(() => {});
		const real = new InMemoryJobStore();
		const throwingStore: JobStore = {
			create: () => real.create(),
			get: (id) => real.get(id),
			transition: (id, status, opts) => real.transition(id, status, opts),
			attachResults: () => {
				throw new Error("disk full");
			},
		};
		const executor = new JobExecutor({
			store: throwingStore,
			scanners: [makeScanner("alpha", async () => successOutput("alpha"))],
			scannerTimeoutMs: 5000,
				totalDeadlineMs: 80_000,
			maxConcurrent: 1,
		});
		const job = executor.submit(input);
		await executor.idle();
		expect(real.get(job.id)!.status).toBe("failed");
		expect(real.get(job.id)!.error).toBe("disk full");
		expect(logSpy).toHaveBeenCalled();
		logSpy.mockRestore();
	});
});
