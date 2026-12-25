import type {ScannerInput, SkillScanner} from "../../contract/scanner.js";
import {logger} from "../../logger.js";
import {runScanners} from "../runner.js";
import {runReviewers, DEFAULT_REVIEW_OPTS, type ReviewStageOpts} from "../../review/stage.js";
import type {FindingReviewer} from "../../review/types.js";
import type {JobStore, ScanJob} from "./store.js";

export interface JobExecutorDeps {
	store: JobStore;
	scanners: SkillScanner[];
	/** Per-scanner hard timeout ([jobs].scanner_timeout_ms). */
	scannerTimeoutMs: number;
	/** Total job wall clock ([jobs].total_deadline_ms); the review gets only what is left of it. */
	totalDeadlineMs: number;
	/** Jobs running simultaneously ([jobs].max_concurrent). */
	maxConcurrent: number;
	/** Post-scan reviewers ([review] config); empty list disables the stage. */
	reviewers?: FindingReviewer[];
	/** Eligibility and caps for the review stage; required when reviewers exist. */
	reviewOpts?: ReviewStageOpts;
}

/** Opt-in jobs running simultaneously. One, as many as the AI judge's shim runs by default. */
export const MAX_CONCURRENT_OPT_IN = 1;

/**
 * An opt-in job that waited longer than this is failed instead of run. Its caller gives up after
 * 75 s, so a later start would pay for an answer that nobody collects: keep this plus
 * [scanners.cisco_ai].scan_timeout_ms below that.
 */
export const OPT_IN_MAX_WAIT_MS = 20_000;

/** A bounded number of slots; a counter plus FIFO thunks, no library needed. */
class Lane {
	private running = 0;
	private readonly pending: Array<() => void> = [];

	constructor(private readonly size: number) {}

	get isIdle(): boolean {
		return this.running === 0;
	}

	acquire(): Promise<void> {
		if (this.running < this.size) {
			this.running++; // synchronous increment — atomic in single-threaded JS
			return Promise.resolve();
		}
		return new Promise<void>((resolve) => {
			this.pending.push(resolve);
		});
	}

	release(): void {
		const next = this.pending.shift();
		// Transfer the slot directly — do not decrement, or a fresh submit() could grab the slot
		// before the woken waiter resumes and overrun the lane's size.
		if (next) next();
		else this.running--;
	}
}

/**
 * Runs scan jobs with a bounded concurrency. Jobs that run an opt-in scanner have a lane of their
 * own: they wait on a model for up to a minute, and must not hold the slots that ordinary scans need.
 */
export class JobExecutor {
	private readonly ordinary: Lane;
	private readonly optIn = new Lane(MAX_CONCURRENT_OPT_IN);
	private readonly idleWaiters: Array<() => void> = [];

	constructor(private readonly deps: JobExecutorDeps) {
		this.ordinary = new Lane(deps.maxConcurrent);
	}

	/**
	 * Creates a job, schedules the scan, returns immediately. `excludeScanners` names scanner ids
	 * that must not run for this job at all (not run and hidden): the caller decides, e.g. no
	 * consent to send content to a model provider. `includeScanners` names the opt-in scanners this
	 * job asks for; an opt-in scanner nobody names does not run. Exclusion wins over inclusion.
	 */
	submit(input: ScannerInput, excludeScanners: readonly string[] = [], includeScanners: readonly string[] = []): ScanJob {
		const job = this.deps.store.create();
		const scanners = this.deps.scanners.filter((s) => !excludeScanners.includes(s.id) && (!s.optIn || includeScanners.includes(s.id)));
		void this.runWhenSlotFree(job.id, input, scanners, excludeScanners);
		return job;
	}

	/** Resolves once no jobs are running or pending — tests and shutdown. */
	idle(): Promise<void> {
		if (this.isIdle()) return Promise.resolve();
		return new Promise((resolve) => {
			this.idleWaiters.push(resolve);
		});
	}

	/** A lane with waiters always has a running job, so idle lanes have none pending either. */
	private isIdle(): boolean {
		return this.ordinary.isIdle && this.optIn.isIdle;
	}

	private async runWhenSlotFree(jobId: string, input: ScannerInput, scanners: SkillScanner[], excludeScanners: readonly string[]): Promise<void> {
		const isOptIn = scanners.some((s) => s.optIn);
		const lane = isOptIn ? this.optIn : this.ordinary;
		const submittedAt = Date.now();
		await lane.acquire();
		try {
			if (isOptIn && Date.now() - submittedAt > OPT_IN_MAX_WAIT_MS) {
				logger.warn({module: "core.jobs.executor", jobId}, "opt-in scan waited too long; not run");
				this.deps.store.transition(jobId, "failed", {error: "too many scans of this kind at once; try again later"});
				return;
			}
			await this.runJob(jobId, input, scanners, excludeScanners);
		} finally {
			lane.release();
			if (this.isIdle()) for (const waiter of this.idleWaiters.splice(0)) waiter();
		}
	}

	private async runJob(jobId: string, input: ScannerInput, scanners: SkillScanner[], excludeScanners: readonly string[]): Promise<void> {
		const {store, scannerTimeoutMs} = this.deps;
		const startAt = Date.now();
		store.transition(jobId, "running");
		try {
			// runScanners never throws by design — per-scanner failures land as
			// errored/timeout/skipped run records. A throw here is infrastructure.
			const results = await runScanners(scanners, input, {timeoutMs: scannerTimeoutMs});
			// The review stage asks a model about deterministic findings; it stamps
			// payload.reviews and never throws. Reviewers in excludeScanners do not run
			// (the consent gate reuses the same id-space as scanners).
			if (this.deps.reviewers?.length) {
				const opts = {...(this.deps.reviewOpts ?? DEFAULT_REVIEW_OPTS), deadlineAt: startAt + this.deps.totalDeadlineMs};
				await runReviewers(this.deps.reviewers, input, results, opts, excludeScanners);
			}
			store.attachResults(jobId, results);
			store.transition(jobId, "completed");
		} catch (err) {
			logger.error({module: "core.jobs.executor", jobId, err}, "scan job failed");
			store.transition(jobId, "failed", {error: err instanceof Error ? err.message : String(err)});
		}
	}
}
