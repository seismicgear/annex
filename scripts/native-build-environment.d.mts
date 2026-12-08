export type NativeBuildPaths = Readonly<{
  sourceRoot: string; root: string; cargoTarget: string; browserGenerated: string;
  desktopAssets: string; clientStaging: string; clientDist: string; tauriTools: string;
  membershipProof: string; browserDtls: string; browserMedia: string;
}>;
export function buildPaths(sourceRoot: string, environment?: NodeJS.ProcessEnv): NativeBuildPaths;
export function buildEnvironment(sourceRoot: string, environment?: NodeJS.ProcessEnv): NodeJS.ProcessEnv;
export function admitBuildSource(sourceRoot: string, environment?: NodeJS.ProcessEnv): Promise<Readonly<{
  schema: 'ki.rtc.native-source-admission.v1'; repository: string; packageVersion: string;
  manifestSha256: string; [name: string]: unknown;
}>>;
