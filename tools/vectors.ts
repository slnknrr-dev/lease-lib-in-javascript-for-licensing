// vectors.ts — bun tools/vectors.ts: buildVectors() → vectors/<name>.json
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildVectors } from "./build-vectors";

for (const [name, v] of Object.entries(buildVectors())) {
  const file = join(import.meta.dir, "..", "vectors", `${name}.json`);
  writeFileSync(file, JSON.stringify(v, null, 2) + "\n");
  console.log(`wrote ${file}`);
}
