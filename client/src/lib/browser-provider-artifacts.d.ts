declare module '@annex-browser-dtls/artifact.json' {
  const artifact: { schema: string; sourceSha256: string; emscriptenVersion: string;
    boringsslRevision: string; moduleSha256: string; wasmSha256: string; wasmMaximumBytes: number };
  export default artifact;
}
declare module '@annex-browser-media/artifact.json' {
  const artifact: { schema: string; sourceSha256: string; wasmBindgenVersion: string; moduleSha256: string; wasmSha256: string };
  export default artifact;
}
