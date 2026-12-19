// Seed script for the demo test user: Alex Mercer — CORE SEED (21 facts).
// Uses fictional demo data only (no real personal information, emails, or
// internal pricing). Demonstrates multi-assistant scoping, versioning,
// preferences, commitments, and deterministic recall.
// Run: npm run test:seed
import { existsSync, rmSync } from "node:fs";
import { MemoryPackage } from "../src/api";

export const SEED_FACTS = [
  { type: "fact", key: "person.name", value: "Alex Mercer", source: "user-stated" },
  { type: "fact", key: "person.age", value: 32, source: "user-stated" },
  { type: "fact", key: "person.location", value: "Portland, Oregon", source: "user-stated" },
  { type: "fact", key: "education.school", value: "Cascade State University", source: "user-stated" },
  { type: "fact", key: "education.degree", value: "Bachelor of Science in Data Science at Cascade State University, focusing on distributed systems, applied AI, and security, with a minor in psychology.", source: "user-stated" },
  { type: "fact", key: "work.company", value: "Northstar", source: "user-stated" },
  { type: "fact", key: "work.brand", value: "Northstar", source: "user-stated" },
  { type: "fact", key: "work.brand-hierarchy", value: "Northstar is the company; Portfolio Record is the user-owned product within it", source: "user-stated" },
  { type: "fact", key: "work.tagline", value: "Own your context across every tool.", source: "user-stated" },
  { type: "fact", key: "work.priority", value: "Universities and workforce partners first; developer communities second; broader launch after pilot validation", source: "user-stated" },
  { type: "fact", key: "work.product-model", value: "Core record is free and owned by the user; optional advisory services are offered separately", source: "user-stated" },
  { type: "fact", key: "work.business-email", value: "alex@example.com", source: "user-stated" },
  { type: "fact", key: "work.website", value: "example.com", source: "user-stated" },
  { type: "fact", key: "work.launch-price", value: "Core tier free; optional team and advisory tiers determined per pilot scope", source: "user-stated" },
  { type: "preference", key: "assistant.role", value: "executive assistant and technical collaborator", source: "user-stated" },
  { type: "preference", key: "assistant.tone", value: "direct, warm, and concise", source: "user-stated" },
  { type: "commitment", key: "work.mode", value: "iterative sprints; working together as a focused team", source: "user-stated" },
  { type: "fact", key: "accounts.assistants", value: "Atlas, Nova, Echo, Relay, Sage — five independent accounts", source: "user-stated" },
  { type: "commitment", key: "work.build-freeze", value: "Northstar core first; bug fixes and stability tweaks only until pilot onboarding completes", source: "user-stated" },
  { type: "preference", key: "records.standard", value: "Memory and records stay clear, professional, and verifiable", source: "user-stated" },
  { type: "preference", key: "work.projects-per-bot", value: "separate projects and products with each assistant", source: "user-stated", scope: "echo" },
] as const;

export function seedDemo(vaultPath: string, passphrase: string): {
  vaultPath: string;
  identityHandle: string;
  remembered: number;
  recallChecks: Array<{ query: string; found: boolean; topKey: string | null }>;
  signatureFingerprint: string;
  signatureTraits: number;
  passed: boolean;
} {
  if (existsSync(vaultPath)) rmSync(vaultPath);
  for (const suffix of ["-wal", "-shm", "-journal"]) {
    if (existsSync(vaultPath + suffix)) rmSync(vaultPath + suffix);
  }
  const pkg = new MemoryPackage({ path: vaultPath });
  try {
    const identity = pkg.createIdentity({
      displayName: "Alex Mercer",
      handle: "alex",
      passphrase,
    });
    const tok = pkg.unlock({ handle: "alex", passphrase });
    for (const f of SEED_FACTS) {
      pkg.remember(tok.token, {
        type: f.type as "fact" | "preference" | "commitment",
        key: f.key,
        value: f.value as never,
        source: f.source,
        scope: "scope" in f ? (f.scope as string) : null,
      });
    }
    // v2: record an identity observation (hashed traits only) for the demo user.
    const signature = pkg.recordIdentityObservation(tok.token, {
      texts: ["hey it's me", "Quick status check", "Ship it and verify the tests"],
    });
    const checks: Array<{ query: string; found: boolean; topKey: string | null }> = [];
    for (const q of ["school", "Cascade State University", "company", "tone", "northstar"]) {
      const results = pkg.recall(tok.token, { text: q, limit: 3 });
      checks.push({ query: q, found: results.length > 0, topKey: results[0]?.memory.key ?? null });
    }
    const all = pkg.listMemories(tok.token);
    pkg.lock(tok.token);
    const passed = all.length === SEED_FACTS.length && checks.every((c) => c.found);
    return {
      vaultPath,
      identityHandle: identity.handle,
      remembered: all.length,
      recallChecks: checks,
      signatureFingerprint: signature.fingerprint,
      signatureTraits: signature.traits.length,
      passed,
    };
  } finally {
    pkg.close();
  }
}

if (require.main === module) {
  const pathIdx = process.argv.indexOf("--path");
  const passIdx = process.argv.indexOf("--passphrase");
  const vaultPath = pathIdx >= 0 ? (process.argv[pathIdx + 1] as string) : "./demo.vault.db";
  // Demo-only default passphrase for local testing. Always pass --passphrase for real use.
  const pass = passIdx >= 0 ? (process.argv[passIdx + 1] as string) : "correct-horse-battery-staple-2026";
  console.log(JSON.stringify(seedDemo(vaultPath, pass), null, 2));
}
