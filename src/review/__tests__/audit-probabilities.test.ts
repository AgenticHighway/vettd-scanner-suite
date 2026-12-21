import {describe, expect, it, vi} from "vitest";
import {createSystem1Reviewer} from "../system1-reviewer.js";
import type {ReviewTarget} from "../types.js";

const cfg = {enabled: true, model: "test-only", timeoutMs: 1000, marginThreshold: 0.5, partChars: 10000, maxParts: 25, locate: {enabled: false, targetLines: 30, maxCalls: 1, concurrency: 1, budgetMs: 100}};
const input = {textFiles: new Map([["SKILL.md", "---\nname: demo\ndescription: Test only.\n---\nRead a document."]]), allPaths: ["SKILL.md"]};
const target: ReviewTarget = {key: 0, finding: {category: "security", label: "Synthetic critical", detail: "Test only", severity: "critical", source: "vettd", ruleId: "VTD-0017"}, location: {scope: "skill"}};

describe("review probability evidence", () => {
	it.each(["validity", "severity"] as const)("fails closed on malformed %s distributions", async dimension => {
		const valid = {choice: "real", probabilities: {real: 1, not_executed: 0, not_applicable: 0}, confidence: 1};
		const invalidValidity = {choice: "not_executed", probabilities: {real: -1, not_executed: 2, not_applicable: 0}, confidence: 2};
		const severity = dimension === "severity" ? {choice: "low", probabilities: {low: 2, high: -1}, confidence: 2} : {choice: "low", probabilities: {low: 1}, confidence: 1};
		const validity = dimension === "validity" ? invalidValidity : valid;
		const connector = {model: "test-only", available: () => true, askRules: vi.fn().mockResolvedValue({model: "test-only", answers: {f0_validity: validity, f0_validity2: validity, f0_severity: severity}}), aggregate: vi.fn()};
		const result = await createSystem1Reviewer(cfg, connector).review(input, [target], {config: {contextLines: 40, budgetMs: 1000}});
		expect(result.entries[0]).toMatchObject({status: "failed", reason: "unanswered"});
	});

	// The check must reject only malformed evidence: a well-formed answer still yields a review.
	it("still reviews a well-formed distribution", async () => {
		const validity = {choice: "real", probabilities: {real: 0.9, not_executed: 0.05, not_applicable: 0.05}, confidence: 0.9};
		const severity = {choice: "low", probabilities: {low: 1}, confidence: 1};
		const connector = {model: "test-only", available: () => true, askRules: vi.fn().mockResolvedValue({model: "test-only", answers: {f0_validity: validity, f0_validity2: validity, f0_severity: severity}}), aggregate: vi.fn()};
		const result = await createSystem1Reviewer(cfg, connector).review(input, [target], {config: {contextLines: 40, budgetMs: 1000}});
		expect(result.entries[0]).not.toMatchObject({status: "failed"});
	});
});
