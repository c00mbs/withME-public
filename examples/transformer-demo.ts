// Transformer demo for memory-package v4: real pretrained MiniLM embeddings.
// Run: npm run test:transformer [-- --model-dir <dir>]
// Requires the model (npm run download-minilm) and the optional peer
// dependency onnxruntime-node. Prints the same checks the test suite runs:
// dims, normalisation, determinism, and a semantic-vs-unrelated comparison.
// Exits non-zero with a clear message when the transformer is unavailable
// (it never pretends the local model is the transformer).
import { TransformerEmbeddingModel, transformerStatus } from "../src/transformer";

async function main(): Promise<void> {
  const dirIdx = process.argv.indexOf("--model-dir");
  const modelDir = dirIdx >= 0 ? (process.argv[dirIdx + 1] as string) : undefined;
  const status = transformerStatus(modelDir);
  console.log(JSON.stringify({ status }, null, 2));
  if (!status.available) {
    console.error(`transformer unavailable: ${status.reason}`);
    process.exit(1);
  }
  const model = await TransformerEmbeddingModel.load(modelDir ? { modelDir } : {});
  const a = await model.embed("my cat");
  const b = await model.embed("feline companion");
  const c = await model.embed("quarterly tax filing deadline");
  const d = await model.embed("my cat");
  const cos = (x: number[], y: number[]) => x.reduce((s, v, i) => s + v * (y[i] as number), 0);
  console.log(
    JSON.stringify(
      {
        modelId: model.modelId,
        dims: model.dims,
        isRealSession: model.isRealSession,
        norm: Math.sqrt(a.reduce((s, v) => s + v * v, 0)),
        catVsFelineCompanion: Number(cos(a, b).toFixed(4)),
        catVsTaxFiling: Number(cos(a, c).toFixed(4)),
        determinism: Number(cos(a, d).toFixed(4)),
      },
      null,
      2,
    ),
  );
}

void main();
