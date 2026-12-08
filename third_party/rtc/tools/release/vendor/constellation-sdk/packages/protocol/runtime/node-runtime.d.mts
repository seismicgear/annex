export interface SdkRuntimeFile { path: string; sha256: string; bytes: number; mode: number }
export interface SdkRuntimeManifest {
  schema: 'ki.sdk.node-runtime.v1'; version: 1; platform: 'linux' | 'darwin' | 'win32'; architecture: 'x64' | 'arm64';
  nodeVersion: '24.23.0'; opensslVersion: '3.5.10'; executable: string;
  sources: { node: typeof SDK_NODE_SOURCE; openssl: typeof SDK_OPENSSL_SOURCE };
  build: { linkage: 'external-static-openssl'; nodeConfigure: string[]; providerTarget: string;
    providerIdentitySha256: string; recipeSha256: string; providerRecipeSha256: string };
  files: SdkRuntimeFile[];
}
export const SDK_NODE_SOURCE: Readonly<{ version: '24.23.0'; url: string; sha256: string; maximumBytes: number }>;
export const SDK_OPENSSL_SOURCE: Readonly<{ version: '3.5.10'; url: string; sha256: string; bytes: number }>;
export interface SdkRuntimeInstallation {
  schema: 'ki.sdk.runtime-installation.v1'; manifestFile: string; manifestSha256: string; executable: string;
  nodeVersion: string; opensslVersion: string; replayed: boolean;
  environment: { KI_SDK_RUNTIME_MANIFEST_FILE: string; KI_SDK_RUNTIME_MANIFEST_SHA256: string };
}
export function sdkRuntimeFileDigest(file: string, maximumBytes?: number): { bytes: number; sha256: string };
export function protectCreatedSdkRuntimePath(file: string, directory?: boolean): void;
export function assertPrivateSdkRuntimePath(file: string, directory?: boolean): void;
export function copyPinnedSdkRuntimeFile(options: { source: string; destination: string; sha256: string; maximumBytes: number; bytes?: number }): { bytes: number; sha256: string };
export function validateSdkRuntimeManifest(value: unknown): SdkRuntimeManifest;
export function admitSdkRuntimeArtifact(options: { manifestFile: string; manifestSha256: string; protectedInput?: boolean }): {
  manifest: SdkRuntimeManifest; manifestFile: string; manifestSha256: string; executable: string;
};
export function installSdkRuntime(options: { manifestFile: string; manifestSha256: string; directory: string }): SdkRuntimeInstallation;
export function installSdkRuntimeFromArguments(argv: string[]): SdkRuntimeInstallation;
export function requireSdkRuntimeProvider(): void;
export function ensureSdkRuntime(options: { entry: string; argv?: string[]; manifestFile?: string; manifestSha256?: string }): Promise<boolean>;
