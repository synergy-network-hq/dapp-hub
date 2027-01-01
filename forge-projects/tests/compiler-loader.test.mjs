import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { registerHooks } from "node:module";
import test from "node:test";

test("the loader exposes only matching compiler artifacts", async (t) => {
  const ide = new URL("../src/lib/ide/", import.meta.url);
  const binding = new URL("generated/synq_compiler.js", ide);
  const wasm = new URL("../assets/compiler/synq_compiler_bg.wasm", import.meta.url);
  const { QUICK_START_SYNQ: source } = await import(new URL("../synq.ts", ide));
  const real = await import(binding);
  await real.default({ module_or_path: await readFile(wasm) });
  // Intercept only the compiler result, keeping the real bundled compiler and loader.
  let change = () => {};
  globalThis.editForgeOutput = (input) => {
    const result = real.compileSynq(input);
    change(result);
    return result;
  };
  const hook = registerHooks({
    resolve(name, context, next) {
      if (context.parentURL === new URL("compiler.ts", ide).href) {
        if (name === "../environment") return next("../environment.ts", context);
        if (name === "./generated/synq_compiler.js") {
          return next("data:text/javascript,export default async function init(){}; export const compileSynq=globalThis.editForgeOutput", context);
        }
      }
      return next(name, context);
    },
  });
  t.after(() => { hook.deregister(); delete globalThis.editForgeOutput; });
  const { compileSynqSource } = await import(new URL("compiler.ts", ide));
  const compile = () => compileSynqSource(source, "Counter.synq");
  const result = await compile();
  assert.equal(result.ok, true, JSON.stringify(result.diagnostics));
  assert.equal(result.artifacts.abi.contract, "Counter");
  for (const [label, transform] of Object.entries({
    network: r => { r.artifacts.manifest.required_network_id = "other"; },
    chain: r => { r.artifacts.manifest.required_chain_id = 1266; },
    policy: r => { r.artifacts.manifest.security_policy = "other"; },
    signature: r => { r.artifacts.manifest.required_signature_algorithm = "other"; },
    version: r => { r.artifacts.manifest.bytecode_version = 1; },
    code: r => { r.artifacts.bytecodeHex = "00" + r.artifacts.bytecodeHex.slice(2); },
    abi: r => { r.artifacts.abi.methods.pop(); },
    source: r => { r.artifacts = real.compileSynq(source + "\n").artifacts; },
    schema: r => { r.artifacts.hashes.storageSchema = "0".repeat(64); },
    failed: r => { r.ok = false; },
  })) {
    change = r => {
      transform(r);
      r.artifacts.hashes.manifest = createHash("sha256").update(JSON.stringify(r.artifacts.manifest)).digest("hex");
    };
    const rejected = await compile();
    assert.equal(rejected.ok, false, label);
    assert.equal(rejected.artifacts, null, label);
  }
});
