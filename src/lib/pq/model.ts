// Findings and inventory entries produced by the post-quantum checks. Entries
// carry algorithm names, classes and fingerprints only: never key values,
// token values or other secrets.

import { refsFor, type RuleRefs } from "../taxonomy.js";
import { cleanName, ir8547Dates, worstSeverity, type AlgClass, type Classification, type PqSeverity } from "./classify.js";
import { pqRule, type PqRuleId } from "./rules.js";

export interface PqFinding {
  rule_id: PqRuleId;
  severity: PqSeverity;
  title: string;
  location: string;
  detail: string;
  algorithms?: { name: string; class: AlgClass }[];
  json_path?: string;
  material?: "private" | "public";
  remediation: string;
  refs: RuleRefs;
}

export type AssetType = "protocol" | "algorithm" | "certificate" | "public-key" | "private-key" | "token";

export interface CryptoAsset {
  type: AssetType;
  name: string;
  alg_class?: AlgClass;
  usage?: Classification["usage"];
  location: string;
  source: "tls-handshake" | "certificate" | "advertised-alg" | "jwks" | "config";
  fingerprint?: string;
  json_path?: string;
  nist_ir_8547?: { deprecated_after?: string; disallowed_after: string };
}

export interface FindingOptions {
  json_path?: string;
  material?: "private" | "public";
}

/**
 * Build a finding. Policy rules take the worst severity among the
 * classifications and return undefined when every algorithm passes.
 */
export function makeFinding(
  id: PqRuleId, detail: string, location: string, classes: Classification[] = [], options: FindingOptions = {},
): PqFinding | undefined {
  const rule = pqRule(id);
  let severity: PqSeverity | undefined = rule.severity;
  if (rule.severity_source === "policy") severity = worstSeverity(classes);
  if (id === "SEN-PQ-008" && options.material !== "private") severity = "info";
  if (!severity) return undefined;
  return {
    rule_id: id, severity, title: rule.title, location, detail,
    ...(classes.length ? { algorithms: classes.map((c) => ({ name: c.algorithm, class: c.alg_class })) } : {}),
    ...(options.json_path ? { json_path: options.json_path } : {}),
    ...(options.material ? { material: options.material } : {}),
    remediation: rule.remediation,
    refs: refsFor(id),
  };
}

export function asset(
  type: AssetType, c: Classification | undefined, location: string, source: CryptoAsset["source"],
  extra: Partial<CryptoAsset> = {},
): CryptoAsset {
  const dates = c ? ir8547Dates(c) : undefined;
  return {
    type, name: c ? cleanName(c.algorithm) : type, location, source,
    ...(c ? { alg_class: c.alg_class, usage: c.usage } : {}),
    ...(dates ? { nist_ir_8547: dates } : {}),
    ...extra,
  };
}

export interface Evaluation { assets: CryptoAsset[]; findings: PqFinding[] }

export function push(into: Evaluation, finding: PqFinding | undefined): void {
  if (finding) into.findings.push(finding);
}
