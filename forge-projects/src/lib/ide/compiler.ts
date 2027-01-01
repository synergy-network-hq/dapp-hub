import type {
  ForgeDiagnostic,
  SynqArtifacts,
  SynqCompileResult,
} from "./types";

type RawCompileResult = {
  ok: boolean;
  compilerVersion: string;
  diagnostics: Array<Omit<ForgeDiagnostic, "file">>;
  artifacts?: SynqArtifacts;
};

type SynqCompilerModule = {
  compileSynq: (source: string) => RawCompileResult;
};

let compilerPromise: Promise<SynqCompilerModule> | null = null;

async function sha256(value: string | BufferSource) {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, "0")).join("");
}

// Match the bundled compiler's ArtifactBundle before exposing any deployment bytes.
// These are consistency checks. Native admission still verifies the signed intent.
export async function matchesCompilation(source: string, artifacts?: SynqArtifacts) {
  if (!artifacts) return false;
  const { abi, manifest, hashes, bytecodeHex } = artifacts;
  if (
    manifest.required_chain_id !== 9969 ||
    manifest.required_network_id !== "synergy-testnet" ||
    manifest.security_policy !== "QACE-SYNQ-R1" ||
    manifest.required_signature_algorithm !== "ML-DSA-87" ||
    abi.security_requirements.signature_algorithm !== manifest.required_signature_algorithm ||
    manifest.contract_name !== abi.contract ||
    manifest.artifact_format !== "synq-stateful-ir-v2" ||
    manifest.bytecode_version !== 2 ||
    manifest.required_aivm_version !== "0.1" ||
    manifest.manifest_version !== "0.1" || abi.abi_version !== "0.1" ||
    manifest.source_hash !== hashes.source ||
    manifest.storage_schema_hash !== hashes.storageSchema ||
    manifest.bytecode_hash !== hashes.bytecode ||
    manifest.abi_hash !== hashes.abi ||
    !bytecodeHex.startsWith("53594e5149523200") || // SYNQIR2 followed by NUL
    bytecodeHex.length < 24 || bytecodeHex.length % 2 !== 0 ||
    /[^0-9a-f]/.test(bytecodeHex) ||
    Number.parseInt(bytecodeHex.slice(16, 24), 16) !== bytecodeHex.length / 2 - 12
  ) return false;
  const code = new Uint8Array(bytecodeHex.length / 2);
  for (let i = 0; i < code.length; ++i) {
    code[i] = Number.parseInt(bytecodeHex.slice(i * 2, i * 2 + 2), 16);
  }
  const [input, bytecode, schema, api, bundle] = await Promise.all([
    sha256(source), sha256(code), sha256(JSON.stringify(abi.state_schema)),
    sha256(JSON.stringify(abi)), sha256(JSON.stringify(manifest)),
  ]);
  return input === hashes.source && bytecode === hashes.bytecode &&
    schema === hashes.storageSchema && api === hashes.abi && bundle === hashes.manifest;
}

async function loadCompiler() {
  if (!compilerPromise) {
    compilerPromise = import("./generated/synq_compiler.js").then(
      async (generatedModule) => {
        await generatedModule.default({
          module_or_path: new URL("../../../assets/compiler/synq_compiler_bg.wasm",import.meta.url).href,
        });
        return generatedModule as SynqCompilerModule;
      },
    );
  }
  return compilerPromise;
}

export async function compileSynqSource(
  source: string,
  file: string,
): Promise<SynqCompileResult> {
  const startedAt = performance.now();
  try {
    const compiler = await loadCompiler();
    const result = compiler.compileSynq(source);
    if (result.ok && !(await matchesCompilation(source, result.artifacts))) {
      return {
        ok: false,
        compilerVersion: result.compilerVersion,
        diagnostics: [{
          severity: "error",
          message: "The compiler output does not match this source and the Synergy Testnet AIVM profile.",
          source: "Forge compiler artifact check",
          file,
        }],
        artifacts: null,
        durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
        file,
      };
    }
    return {
      ok: result.ok,
      compilerVersion: result.compilerVersion,
      diagnostics: result.diagnostics.map((diagnostic) => ({
        ...diagnostic,
        file,
      })),
      artifacts: result.ok ? result.artifacts ?? null : null,
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      file,
    };
  } catch (error) {
    return {
      ok: false,
      compilerVersion: "unavailable",
      diagnostics: [
        {
          severity: "error",
          message:
            error instanceof Error
              ? `SynQ compiler could not start: ${error.message}`
              : "SynQ compiler could not start.",
          source: "ForgeIDE compiler loader",
          file,
        },
      ],
      artifacts: null,
      durationMs: Math.max(1, Math.round(performance.now() - startedAt)),
      file,
    };
  }
}

export async function warmSynqCompiler() {
  await loadCompiler();
}
