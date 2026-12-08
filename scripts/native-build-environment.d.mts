export interface NativeBuildPaths {
  sourceRoot: string;
  root: string;
  cargoTarget: string;
  browserGenerated: string;
  membershipProof: string;
  browserDtls: string;
  browserMedia: string;
}
export function buildPaths(sourceRoot: string, environment?: NodeJS.ProcessEnv): Readonly<NativeBuildPaths>;
export function buildEnvironment(sourceRoot: string, environment?: NodeJS.ProcessEnv): NodeJS.ProcessEnv;
export function admitBuildSource(sourceRoot: string, environment?: NodeJS.ProcessEnv): Promise<Readonly<{
  schema: string; repository: string; packageVersion: string; manifestSha256: string;
}>>;
