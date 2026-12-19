# Transformer embeddings — Memory Package v4

## What it is

A REAL pretrained embedding model — `sentence-transformers/all-MiniLM-L6-v2`
— run locally via ONNX Runtime, behind the same scorer contract as v3's
deterministic local model:

| | Local model (v3) | Transformer (v4) |
|---|---|---|
| Model | `memory-package-local-embed-v1` (lexicon + random projection) | `sentence-transformers/all-MiniLM-L6-v2-onnx` (pretrained, 6 layers) |
| Dimensions | 384 | 384 |
| Normalisation | L2 | L2 |
| Scoring | cosine → 0–30, positive only | cosine → 0–30, positive only |
| Interface | sync `VectorScorer` | async `AsyncVectorScorer` (`recallAsync()`) |
| Dependencies | none | optional peer `onnxruntime-node` + downloaded model files |

## Setup

```bash
npm run download-minilm   # fetches model.onnx (~87 MB), vocab.txt, config.json
                          # into models/all-MiniLM-L6-v2/ (git-ignored, not shipped)
npm install               # dev dependencies include onnxruntime-node for tests
```

`onnxruntime-node` is an **optional peer dependency** (`peerDependenciesMeta.optional`):
npm never auto-installs it, and the package installs, builds, and tests
cleanly without it. The model weights are never bundled and never downloaded
at runtime — only the script above fetches them, from Hugging Face.

## Use

```typescript
import { MemoryPackage } from "memory-package";

const pkg = new MemoryPackage({ path: "./my.vault.db" });
const tok = pkg.unlock({ handle: "alex", passphrase: "..." });

// Strict: throws clearly when the runtime or model files are missing.
const scorer = await pkg.useTransformerEmbeddings();
const results = await pkg.recallAsync(tok.token, { text: "feline companion", useVector: true });

// Forgiving: falls back to the local model explicitly, reporting why.
const out = await pkg.tryUseTransformerEmbeddings();
// out = { scorer, modelId, transformer: true|false, fallback: "local"|null, reason? }
```

## How it works

1. **Tokenisation** — BERT WordPiece over the model's own `vocab.txt`
   (`src/transformer.ts`, `WordPieceTokenizer`): lowercase, split on
   non-alphanumerics, greedy longest-match, `##` continuation, `[UNK]`
   fallback, `[CLS]`/`[SEP]`, 256-token cap.
2. **Inference** — ONNX Runtime, CPU provider, `last_hidden_state` output.
3. **Pooling** — mean-pooling over attention-masked tokens, then L2
   normalisation (the standard sentence-transformers recipe for MiniLM).
4. **Scoring** — `createTransformerEmbeddingScorer()` embeds the query text
   (or uses a caller-supplied 384-dim `query.vector`) and each candidate
   memory's key + canonical value; cosine similarity maps to 0–30, firing
   only on positive similarity — exactly the local scorer's contract.

## Measured here (2026-11-17, this environment)

| Check | Result |
|---|---|
| Dimensions / norm | 384-dim, L2 norm 1.0000 |
| Determinism | same text → cosine 1.0000 |
| "my cat" ~ "feline companion" | **0.4697** |
| "my cat" ~ "quarterly tax filing deadline" | 0.1111 |
| `recallAsync("feline companion")` | `pet.cat` first, `vectorScore` > 0 (keyword recall finds nothing) |
| Tokenisation | "my cat" → `[101, 2026, 4937, 102]` |

## Honest limits

- **Async only.** ONNX inference is async, so the transformer scorer
  implements `AsyncVectorScorer`, not the synchronous `VectorScorer`. Sync
  `recall()` is unchanged and still takes the local scorer.
- **Not installed by default.** A fresh install has no runtime and no model
  files. `TransformerEmbeddingModel.load()` throws a clear
  "transformer embeddings unavailable" error in that case — it never
  silently substitutes the local model and never pretends a stub is
  pretrained.
- **Test doubles are labelled.** The test suite uses a stub ONNX session to
  prove tokenisation, pooling, and scorer wiring with zero dependencies.
  A stub-loaded model reports `isRealSession: false` and is never presented
  as the pretrained model. The real-model tests are gated: they run only
  when the model files and `onnxruntime-node` are present, and skip with a
  recorded reason otherwise.
- **Model provenance.** The weights come from Hugging Face
  (`sentence-transformers/all-MiniLM-L6-v2`, Apache-2.0). The download
  script verifies `config.json` `hidden_size` is 384. A tampered model
  file could produce wrong embeddings (a correctness issue, not a vault
  breach — embeddings never touch keys or plaintext values; the scorer only
  ranks memories the caller is already authorised to read). Verify model
  provenance before production use.
- **Size.** `onnxruntime-node` installs ~570 MB (its GPU binary is
  included by the upstream install script) and the model is ~87 MB. That
  is exactly why both are optional: a memory package must not force a
  half-gigabyte dependency on every user.
