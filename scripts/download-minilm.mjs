// Download the pretrained all-MiniLM-L6-v2 ONNX model files for v4.
// Usage: npm run download-minilm [-- --dir <dir>]
// Fetches from Hugging Face (sentence-transformers/all-MiniLM-L6-v2):
//   onnx/model.onnx (~87 MB), vocab.txt, config.json, tokenizer_config.json
// into models/all-MiniLM-L6-v2/ (git-ignored, NOT shipped with the package).
//
// Supply-chain pinning (2026-12-05): every file's SHA-256 is pinned below
// (computed from the upstream files on 2026-12-05). Downloads — and files
// already on disk — are verified against these hashes and the script
// FAILS CLOSED on any mismatch. Previously the script checked only
// config.json's hidden_size, which proves nothing about the weights.
// The model is Apache-2.0 licensed; the weights are the pretrained model,
// not a product of this package. No user data is sent anywhere by this script.
import { createWriteStream, existsSync, mkdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";

const BASE = "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/main";
const FILES = [
  { remote: "onnx/model.onnx", local: "model.onnx", sha256: "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452" },
  { remote: "vocab.txt", local: "vocab.txt", sha256: "07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3" },
  { remote: "config.json", local: "config.json", sha256: "953f9c0d463486b10a6871cc2fd59f223b2c70184f49815e7efbcab5d8908b41" },
  { remote: "tokenizer_config.json", local: "tokenizer_config.json", sha256: "acb92769e8195aabd29b7b2137a9e6d6e25c476a4f15aa4355c233426c61576b" },
];

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

async function download(url, dest) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok || !res.body) throw new Error(`download failed (${res.status}): ${url}`);
  await pipeline(res.body, createWriteStream(dest));
}

async function ensureVerified(f, dir) {
  const dest = join(dir, f.local);
  for (let attempt = 0; attempt < 2; attempt++) {
    if (existsSync(dest) && statSync(dest).size > 0) {
      const actual = sha256File(dest);
      if (actual === f.sha256) {
        console.log(`verified: ${dest} (sha256 ${actual.slice(0, 12)}…, ${statSync(dest).size} bytes)`);
        return;
      }
      console.error(`hash mismatch for ${dest}: got ${actual}, expected ${f.sha256} — deleting and re-downloading`);
      rmSync(dest);
    }
    console.log(`downloading ${f.remote} ...`);
    await download(`${BASE}/${f.remote}`, dest);
  }
  const actual = sha256File(dest);
  if (actual !== f.sha256) {
    throw new Error(`SHA-256 verification FAILED for ${f.local}: got ${actual}, expected ${f.sha256}. Failing closed — the file was left at ${dest} for inspection but must not be trusted.`);
  }
  console.log(`verified: ${dest} (sha256 ${actual.slice(0, 12)}…, ${statSync(dest).size} bytes)`);
}

async function main() {
  const dirIdx = process.argv.indexOf("--dir");
  const dir = dirIdx >= 0 && process.argv[dirIdx + 1] ? process.argv[dirIdx + 1] : "models/all-MiniLM-L6-v2";
  mkdirSync(dir, { recursive: true });
  for (const f of FILES) {
    await ensureVerified(f, dir);
  }
  const config = JSON.parse(readFileSync(join(dir, "config.json"), "utf8"));
  if (config.hidden_size !== 384) throw new Error(`unexpected hidden_size ${config.hidden_size} — expected 384`);
  console.log(`OK: MiniLM-L6-v2 ready in ${dir} (hidden_size 384, all files SHA-256 verified, vocab ${readFileSync(join(dir, "vocab.txt"), "utf8").split("\n").length} lines)`);
}

main().catch((e) => {
  console.error(`download-minilm failed: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
